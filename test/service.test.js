import test from 'node:test'
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { createServer, get } from 'node:http'
import { createConnection } from 'node:net'
import { once } from 'node:events'
import { setTimeout as sleep } from 'node:timers/promises'
import { spawn } from 'node:child_process'
import { settings, xrayConfig, subscription } from '../config.js'
import { httpService } from '../index.js'

const randomSeed = () => randomBytes(32).toString('base64url')
const env = { ARGO_DOMAIN: 'ip.example.org', PROFILE_SEED: randomSeed(), UUID: randomUUID() }
const decode = s => Buffer.from(s, 'base64').toString()
const records = c => decode(subscription(c)).split('\n')
const local = '127.0.0.1'

test('subscription contains three encrypted profiles with stable independent IDs', () => {
  const c = settings(env)
  const lines = records(c)
  assert.equal(lines.length, 3)
  assert.equal(c.subHost, 'sub.example.org')
  assert.equal(c.servicePort, 3000)
  assert.equal(c.tunnelPort, 8001)
  assert.deepEqual(lines, records(settings({ ...env, ARGO_AUTH: 'rotated', UUID: randomUUID() })))
  assert.deepEqual(c.profiles.map(p => [p.alpn, p.port]), [['h3', 443], ['h2', 443], ['h2', 8443]])
  assert.equal(new Set(c.profiles.map(x => x.id)).size, 3)
  for (const [i, raw] of lines.entries()) {
    const u = new URL(raw)
    const p = c.profiles[i]
    assert.equal(u.protocol, 'vless:')
    assert.equal(decodeURIComponent(u.hash.slice(1)), p.label)
    assert.equal(u.username, p.id)
    assert.equal(u.hostname, c.edge)
    assert.equal(Number(u.port), p.port)
    assert.equal(u.searchParams.get('mode'), 'packet-up')
    for (const [name, value] of Object.entries({ sni: c.domain, host: c.domain, encryption: c.encryption,
      alpn: p.alpn, path: c.path, type: 'xhttp', security: 'tls', fp: 'firefox' })) {
      assert.equal(u.searchParams.get(name), value)
    }
  }
  const all = lines.join('\n')
  for (const value of [env.UUID, env.PROFILE_SEED, c.decryption.split('.').at(-1)]) {
    assert.ok(!all.includes(value))
  }
})

test('key rotation changes public keys and IDs, no fallback to public credentials', () => {
  const c = settings(env)
  const other = settings({ ...env, PROFILE_SEED: randomSeed() })
  assert.notEqual(c.encryption, other.encryption)
  assert.notEqual(c.profiles[0].id, other.profiles[0].id)
  const config = xrayConfig(c)
  assert.ok(config.inbounds.every(i => i.listen === local))
  assert.ok(config.outbounds[0].settings.firewall[0].ip.includes('169.254.0.0/16'))
  assert.throws(() => settings({ ARGO_DOMAIN: env.ARGO_DOMAIN }))
  assert.throws(() => settings({ ...env, PROFILE_SEED: '' }))
  assert.throws(() => settings({ ...env, PROFILE_SEED: env.UUID }))
  assert.throws(() => settings({ ...env, PORT: '8001' }))
  assert.throws(() => settings({ ...env, ARGO_DOMAIN: 'bad/path' }))
})

test('TLS-only deployment uses the existing client credential strictly for client IDs', () => {
  const c = settings({ ...env, PROFILE_SEED: undefined })
  assert.equal(c.decryption, 'none')
  assert.equal(new Set(c.profiles.map(p => p.id)).size, 3)
  for (const line of records(c)) {
    assert.equal(new URL(line).searchParams.get('encryption'), 'none')
    assert.equal(new URL(line).searchParams.get('security'), 'tls')
  }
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
async function exerciseCore(t, seed) {
  const c = settings({ ...env, PROFILE_SEED: seed, ARGO_PORT: '14801' })
  const endpoint = await serve(t, createServer((req, res) => res.end('local reply')))
  const server = xrayConfig(c)
  // Allow the test-only loopback HTTP server. Production denies private destinations.
  server.outbounds[0].settings.redirect = local + ':' + endpoint
  server.outbounds[0].settings.firewall.unshift({ action: 'allow', ip: [local], port: endpoint })
  await startCore(t, server, c.tunnelPort)
  for (const [i, p] of c.profiles.entries()) {
    const clientPort = 14811 + i
    const u = new URL(records(c)[i])
    const q = Object.fromEntries(u.searchParams)
    const outbound = {
      protocol: u.protocol.slice(0, -1),
      settings: { address: local, port: c.tunnelPort, id: u.username, encryption: q.encryption },
      streamSettings: {
        network: q.type, [q.type + 'Settings']: { host: q.host, path: q.path, mode: q.mode }
      }
    }
    await startCore(t, { log: { loglevel: 'none' },
      inbounds: [{ listen: local, port: clientPort, protocol: 'http' }], outbounds: [outbound] }, clientPort)
    for (let request = 0; request < 2; request++) {
      const result = await read(clientPort, 'http://example.org/check', 'example.org')
      assert.equal(result.body, 'local reply', p.label)
    }
  }
}

test('Xray to Xray for all three client IDs', { skip: !process.env.XRAY_EXE }, async t => {
  await t.test('with VLESS Encryption', sub => exerciseCore(sub, env.PROFILE_SEED))
  await t.test('with TLS terminated at the trusted local connector', sub => exerciseCore(sub))
})
