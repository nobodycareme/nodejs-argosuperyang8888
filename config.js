import { createPrivateKey, createPublicKey, hkdfSync } from 'node:crypto'
import { isIPv4 } from 'node:net'

const loopback = '127.0.0.1'
const b64 = value => Buffer.from(value, 'utf8').toString('base64')

function host(value, field) {
  if (!value || value.length > 253 || !value.includes('.') ||
      !value.split('.').every(x => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(x))) {
    throw Error('Invalid ' + field)
  }
  return value.toLowerCase()
}

function port(value) {
  const n = Number(value)
  if (!Number.isInteger(n) || n < 1024 || n > 65535) throw Error('Invalid listener port')
  return n
}

// The original UUID can identify clients. It was already distributed to them,
// so it must never be used to derive a server authentication key.
function keyMaterial(env, domain) {
  const value = env.PROFILE_SEED?.trim()
  const client = (env.VLESS_KEY || env.UUID || '').trim()
  const encrypted = value !== undefined
  if (!encrypted && !/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(client)) {
    throw Error('Missing VLESS credential')
  }
  const seed = encrypted ? Buffer.from(value, 'base64url') : Buffer.from(client)
  if (encrypted && (seed.length !== 32 || seed.toString('base64url') !== value)) {
    throw Error('Set PROFILE_SEED to 32 random bytes encoded as unpadded base64url')
  }
  const derive = (name, length) => Buffer.from(hkdfSync('sha256', seed,
    Buffer.from('koyeb-profile-service/v3/' + domain), Buffer.from(name), length))
  function clientId(name) {
    const id = derive('user/' + name, 16)
    id[6] = (id[6] & 0x0f) | 0x40
    id[8] = (id[8] & 0x3f) | 0x80
    const hex = id.toString('hex')
    return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join('-')
  }
  if (!encrypted) return { clientId, decryption: 'none', encryption: 'none' }
  function keys() {
    // RFC 8410 PKCS#8 wrapper for the 32-byte X25519 private key.
    const key = createPrivateKey({
      format: 'der', type: 'pkcs8', key: Buffer.concat([
        Buffer.from('302e020100300506032b656e04220420', 'hex'), derive('server/xhttp', 32)
      ])
    })
    const priv = key.export({ format: 'jwk' }).d
    const pub = createPublicKey(key).export({ format: 'jwk' }).x
    return {
      decryption: 'mlkem768x25519plus.native.600s.' + priv,
      encryption: 'mlkem768x25519plus.native.0rtt.' + pub
    }
  }
  return { clientId, ...keys() }
}

export function settings(env) {
  const domain = host(env.ARGO_DOMAIN?.trim(), 'ARGO_DOMAIN')
  const subHost = host(env.SUB_HOST || 'sub.' + domain.split('.').slice(1).join('.'), 'SUB_HOST')
  const edge = env.EDGE_IP || '104.17.131.67'
  if (!isIPv4(edge)) throw Error('Invalid EDGE_IP')
  const subPath = (env.SUB_PATH || 'sub').replace(/^\/+/, '')
  if (!/^[A-Za-z0-9_-]{1,192}$/.test(subPath)) throw Error('Invalid SUB_PATH')
  const servicePort = port(env.PORT || 3000)
  const tunnelPort = port(env.ARGO_PORT || 8001)
  const { clientId, encryption, decryption } = keyMaterial(env, domain)
  const xhttpPort = 13004
  const wsPort = 13005
  if (new Set([servicePort, tunnelPort, xhttpPort, wsPort]).size !== 4) {
    throw Error('Listener port collision')
  }
  // Client-to-edge protocols. The same XHTTP listener accepts all three
  // over the existing HTTP tunnel, including HTTP/3 clients at the edge.
  const profiles = [
    { alpn: 'h3', port: 443 },
    { alpn: 'h2', port: 443 },
    { alpn: 'h2', port: 8443 }
  ].map(({ alpn, port }) => ({
    alpn, port, label: 'Koyeb 美国出口 · XHTTP ' + alpn.toUpperCase() + ' ' + port,
    id: clientId(alpn + '/' + port)
  }))
  // Keep a second edge for the WS mobile fallback. TLS and HTTP always
  // authenticate and route to the configured service hostname.
  const mobileEdge = env.MOBILE_EDGE_IP || '104.20.31.27'
  if (!isIPv4(mobileEdge)) throw Error('Invalid MOBILE_EDGE_IP')
  const mobileWs = { id: clientId('mobile/ws/443'), path: '/mobile-ws', port: 443, address: mobileEdge }
  return {
    domain, subHost, edge, subPath: '/' + subPath, servicePort, tunnelPort,
    path: '/xhttp', profiles, encryption, decryption, xhttpPort, wsPort, mobileWs
  }
}

export function subscription(config, mobile = false) {
  const { domain, edge, profiles, path, encryption, mobileWs } = config
  function uri({ id, port, label }, address, params) {
    return 'vless://' + id + '@' + address + ':' + port + '?' + params + '#' + encodeURIComponent(label)
  }
  function xhttp(profile, label) {
    const params = new URLSearchParams({
      encryption, security: 'tls', sni: domain, ...(!mobile && { fp: 'firefox' }), alpn: profile.alpn,
      type: 'xhttp', host: domain, path, mode: 'packet-up'
    })
    return uri({ ...profile, label }, edge, params)
  }
  if (!mobile) return b64(profiles.map(p => xhttp(p, p.label)).join('\n'))

  const phone = 'Koyeb 美国出口 · 手机 '
  const h2 = port => profiles.find(p => p.alpn === 'h2' && p.port === port)
  const ws = new URLSearchParams({
    encryption, security: 'tls', sni: domain, alpn: 'http/1.1',
    type: 'ws', host: domain, path: mobileWs.path
  })
  return b64([
    xhttp(h2(443), phone + 'A · H2 443'),
    uri({ ...mobileWs, label: phone + 'B · WS 443' }, mobileWs.address, ws),
    xhttp(h2(8443), phone + 'C · H2 8443')
  ].join('\n'))
}

export function xrayConfig({ profiles, tunnelPort, xhttpPort, wsPort, mobileWs, path, decryption }) {
  // Only the tunnel reaches this socket. No raw VLESS users are accepted.
  // A WS upgrade uses its own connection. XHTTP appends session and sequence
  // numbers to its URL, so the XHTTP listener performs its own path check.
  const listeners = [{
    listen: loopback, port: tunnelPort, protocol: 'vless',
    settings: { clients: [], decryption: 'none', fallbacks: [
      { path: mobileWs.path, dest: loopback + ':' + wsPort },
      { dest: loopback + ':' + xhttpPort }
    ] }
  }, {
    listen: loopback, port: xhttpPort, protocol: 'vless',
    settings: { clients: profiles.map(({ id }) => ({ id })), decryption },
    streamSettings: { network: 'xhttp', xhttpSettings: { path, mode: 'packet-up' } }
  }, {
    listen: loopback, port: wsPort, protocol: 'vless',
    settings: { clients: [{ id: mobileWs.id }], decryption },
    streamSettings: { network: 'ws', wsSettings: { path: mobileWs.path } }
  }]
  return {
    log: { loglevel: 'none', access: 'none' },
    inbounds: listeners,
    outbounds: [{
      protocol: 'freedom',
      streamSettings: { sockopt: { domainStrategy: 'ForceIPv4v6' } },
      settings: {
        // Apply after DNS resolution. Do not allow access to local services,
        // private addresses, or cloud metadata through a public subscription.
        firewall: [{
          action: 'block', logLevel: 'none',
          ip: ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
            '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16',
            '198.18.0.0/15', '224.0.0.0/4', '240.0.0.0/4',
            '::/128', '::1/128', 'fc00::/7', 'fe80::/10', 'ff00::/8']
        }]
      }
    }]
  }
}
