import test from 'node:test'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, get } from 'node:http'
import { createConnection } from 'node:net'
import { once } from 'node:events'
import { setTimeout as sleep } from 'node:timers/promises'
import { spawn } from 'node:child_process'
import { settings, xrayConfig, subscription } from '../config.js'
import { httpService } from '../index.js'

const env = { ARGO_DOMAIN: 'ip.example.org', UUID: randomUUID() }
const decode = s => Buffer.from(s, 'base64').toString()
const records = c => decode(subscription(c)).split('\n')
const local = '127.0.0.1'

test('legacy environment produces exactly the three labelled WS/TLS profiles', () => {
  const c = settings(env)
  const [vl, vm, tr] = records(c)
  assert.equal(records(c).length, 3)
  assert.equal(c.subHost, 'sub.example.org')
  assert.equal(c.servicePort, 3000)
  assert.equal(c.tunnelPort, 8001)
  for (const [raw, i] of [[vl, 0], [tr, 2]]) {
    const u = new URL(raw)
    const p = c.profiles[i]
    assert.equal(u.protocol, p.protocol + ':')
    assert.equal(decodeURIComponent(u.hash.slice(1)), p.label)
    assert.equal(u.username, env.UUID)
    assert.equal(u.hostname, c.edge)
    assert.equal(u.port, i === 0 ? '8443' : '443')
    for (const [name, value] of Object.entries({ sni: c.domain, host: c.domain,
      path: p.path + '?ed=2560', type: 'ws', security: 'tls', fp: 'firefox' })) {
      assert.equal(u.searchParams.get(name), value)
    }
  }
  const conf = JSON.parse(decode(vm.slice('vmess://'.length)))
  assert.deepEqual([conf.ps, conf.add, conf.port, conf.id, conf.path, conf.sni, conf.net, conf.tls],
    [c.profiles[1].label, c.edge, '443', env.UUID, '/vmess-argo?ed=2560', c.domain, 'ws', 'tls'])
})

test('credentials are configurable per protocol and invalid values fail closed', () => {
  const c = settings({ ...env, TROJAN_KEY: randomUUID(), VMESS_KEY: randomUUID() })
  assert.equal(new Set(c.profiles.map(x => x.secret)).size, 3)
  const config = xrayConfig(c)
  assert.ok(config.inbounds.every(i => i.listen === local))
  assert.ok(config.outbounds[0].settings.firewall[0].ip.includes('169.254.0.0/16'))
  assert.throws(() => settings({ ARGO_DOMAIN: env.ARGO_DOMAIN }))
  assert.throws(() => settings({ ...env, PORT: '8001' }))
  assert.throws(() => settings({ ...env, ARGO_DOMAIN: 'bad/path' }))
})

async function serve(t, server) {
  server.listen(0, local)
  await once(server, 'listening')
  t.after(() => { server.closeAllConnections(); server.close() })
  return server.address().port
}

function read(port, path, host, method = 'GET') {
  return new Promise((resolve, reject) => {
    const req = get({ hostname: local, port, path, method, headers: { Host: host }, agent: false }, res => {
      let body = ''
      res.on('data', d => { body += d })
      res.once('end', () => resolve({ status: res.statusCode, headers: res.headers, body }))
      res.once('error', reject)
      res.once('aborted', () => reject(Error('aborted')))
    })
    req.setTimeout(4000, () => req.destroy(Error('timeout')))
    req.on('error', reject)
  })
}

test('original subscription route, host isolation, no caching and safe health checks', async t => {
  const c = settings(env)
  const port = await serve(t, httpService(c))
  const feed = await read(port, c.subPath, c.subHost)
  assert.equal(feed.status, 200)
  assert.equal(feed.body, subscription(c))
  assert.match(feed.headers['cache-control'], /no-store/)
  assert.equal((await read(port, '/healthz', 'example.org')).body, 'OK')
  assert.equal((await read(port, c.subPath, 'other.example.org')).status, 404)
  assert.equal((await read(port, '/not-a-feed', c.subHost)).status, 404)
  assert.equal((await read(port, c.subPath, c.subHost, 'POST')).status, 405)
})

async function startCore(t, config, port) {
  const child = spawn(process.env.XRAY_EXE, ['run', '-config', 'stdin:'],
    { stdio: ['pipe', 'ignore', 'ignore'], windowsHide: true })
  t.after(() => { if (child.exitCode === null) child.kill() })
  child.stdin.end(JSON.stringify(config))
  for (let i = 0; i < 75; i++) {
    if (child.exitCode !== null) throw Error('Core exited before ready')
    const ready = await new Promise(resolve => {
      const s = createConnection({ host: local, port })
      s.once('error', () => resolve(false))
      s.once('connect', () => { s.destroy(); resolve(true) })
    })
    if (ready) return
    await sleep(50)
  }
  throw Error('Listener timeout')
}

// Optional integration test. Both cores and the synthetic destination stay on loopback.
test('Xray to Xray data exchange over all three paths', { skip: !process.env.XRAY_EXE }, async t => {
  const c = settings({ ...env, ARGO_PORT: '14801', VMESS_KEY: randomUUID(), TROJAN_KEY: randomUUID() })
  const endpoint = await serve(t, createServer((req, res) => res.end('local reply')))
  const server = xrayConfig(c)
  // Allow the test-only loopback HTTP server. Production denies private destinations.
  server.outbounds[0].settings.redirect = local + ':' + endpoint
  server.outbounds[0].settings.firewall.unshift({ action: 'allow', ip: [local], port: endpoint })
  await startCore(t, server, c.tunnelPort)
  for (const [i, p] of c.profiles.entries()) {
    const clientPort = 14811 + i
    const outbound = {
      protocol: p.protocol,
      settings: {
        address: local, port: c.tunnelPort,
        ...(p.protocol === 'trojan' ? { password: p.secret } : { id: p.secret }),
        ...(p.protocol === 'vless' ? { encryption: 'none' } : {}),
        ...(p.protocol === 'vmess' ? { security: 'auto' } : {})
      },
      streamSettings: { network: 'ws', wsSettings: { host: c.domain, path: p.path + '?ed=2560' } }
    }
    await startCore(t, { log: { loglevel: 'none' },
      inbounds: [{ listen: local, port: clientPort, protocol: 'http' }], outbounds: [outbound] }, clientPort)
    const result = await read(clientPort, 'http://example.org/check', 'example.org')
    assert.equal(result.body, 'local reply', p.protocol)
  }
})
