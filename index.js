import { spawn } from 'node:child_process'
import { createServer } from 'node:http'
import { createConnection } from 'node:net'
import { setTimeout as sleep } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { settings, subscription, xrayConfig } from './config.js'

const localAddresses = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1'])

const shadowrocketClient = /\bShadowrocket\b/i

export function httpService(config) {
  const payload = subscription(config)
  const mobile = subscription(config, true)
  const server = createServer({ maxHeaderSize: 8192, requestTimeout: 10000 }, (request, response) => {
    response.setHeader('Content-Type', 'text/plain; charset=utf-8')
    response.setHeader('Cache-Control', 'private, no-store, max-age=0')
    response.setHeader('X-Content-Type-Options', 'nosniff')
    response.setHeader('X-Robots-Tag', 'noindex, nofollow, noarchive')
    const send = (status, text) => {
      response.writeHead(status, { 'Content-Length': Buffer.byteLength(text) })
      response.end(request.method === 'HEAD' ? undefined : text)
    }
    if (!['GET', 'HEAD'].includes(request.method)) return send(405, 'Method not allowed')
    if (request.url === '/' || request.url === '/healthz') return send(200, 'OK')
    const hostname = request.headers.host?.toLowerCase().split(':')[0]
    const path = request.url?.split('?')[0]
    // Only the tunnel connector can reach the feed. Never trust X-Forwarded-For.
    if (!localAddresses.has(request.socket.remoteAddress) ||
        hostname !== config.subHost || path !== config.subPath) {
      return send(404, 'Not found')
    }
    // Content negotiation only. A user agent never grants access.
    response.setHeader('Vary', 'User-Agent')
    const shadowrocket = shadowrocketClient.test(request.headers['user-agent'] || '')
    send(200, shadowrocket ? mobile : payload)
  })
  server.maxConnections = 64
  server.maxRequestsPerSocket = 100
  return server
}

async function checkPort(port) {
  return new Promise(resolve => {
    const socket = createConnection({ host: '127.0.0.1', port })
    const finish = ok => { socket.destroy(); resolve(ok) }
    socket.setTimeout(500, () => finish(false))
    socket.once('connect', () => finish(true))
    socket.once('error', () => finish(false))
  })
}

async function main() {
  const config = settings(process.env)
  const token = process.env.ARGO_AUTH?.trim()
  if (!token || !/^[a-zA-Z0-9+/=_-]+$/.test(token)) throw Error('Missing or invalid tunnel token')

  const server = httpService(config)
  const children = new Set()
  let stopping = false
  const stop = code => {
    if (stopping) return
    stopping = true
    process.exitCode = code
    server.close()
    server.closeAllConnections()
    for (const child of children) child.kill('SIGTERM')
    setTimeout(() => {
      for (const child of children) child.kill('SIGKILL')
      process.exit(code)
    }, 4000).unref()
  }
  process.once('SIGTERM', () => stop(0))
  process.once('SIGINT', () => stop(0))
  server.on('error', () => { console.error('HTTP listener failed'); stop(1) })

  // Pass only what each binary needs. No secrets in arguments, files or logs.
  const start = (name, args, env, input) => {
    const proc = spawn('/usr/local/bin/' + name, args, {
      env: { HOME: '/tmp', GOMAXPROCS: '2', ...env },
      stdio: [input ? 'pipe' : 'ignore', 'ignore', 'ignore']
    })
    children.add(proc)
    const failed = () => {
      if (stopping) return
      console.error(name + ' unavailable')
      stop(1)
    }
    proc.once('error', failed)
    proc.once('exit', () => { children.delete(proc); failed() })
    if (input) {
      proc.stdin.on('error', failed)
      proc.stdin.end(input)
    }
  }
  const core = xrayConfig(config)
  start('xray', ['run', '-config', 'stdin:'], {}, JSON.stringify(core))
  const ports = core.inbounds.map(i => i.port)
  for (let attempt = 0; attempt < 80; attempt++) {
    if (stopping) return
    if ((await Promise.all(ports.map(checkPort))).every(Boolean)) {
      if (stopping) return
      start('cloudflared', ['tunnel', '--no-autoupdate', '--protocol', 'http2',
        '--loglevel', 'error', '--metrics', '127.0.0.1:0', 'run'], { TUNNEL_TOKEN: token })
      server.listen(config.servicePort, '0.0.0.0', () => console.log('Profile service ready'))
      return
    }
    await sleep(150)
  }
  console.error('Xray startup timeout')
  stop(1)
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(() => {
    console.error('Check required environment variables and service configuration')
    process.exit(1)
  })
}
