import { randomBytes, createPrivateKey, createPublicKey, hkdfSync } from 'node:crypto'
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

// A separate 256-bit random Koyeb secret, never the client UUID or tunnel token.
// Stable across restarts and replicas. Derive independent values for each role.
function keyMaterial(value, domain) {
  const seed = Buffer.from(value?.trim() || '', 'base64url')
  if (seed.length !== 32 || seed.toString('base64url') !== value?.trim()) {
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
  function keys(name) {
    // RFC 8410 PKCS#8 wrapper for the 32-byte X25519 private key.
    const key = createPrivateKey({
      format: 'der', type: 'pkcs8', key: Buffer.concat([
        Buffer.from('302e020100300506032b656e04220420', 'hex'), derive('server/' + name, 32)
      ])
    })
    const priv = key.export({ format: 'jwk' }).d
    const pub = createPublicKey(key).export({ format: 'jwk' }).x
    return {
      decryption: 'mlkem768x25519plus.native.600s.' + priv,
      encryption: 'mlkem768x25519plus.native.0rtt.' + pub
    }
  }
  return { clientId, keys }
}

// Transitional support while validating the new transports on the same tunnel.
// The default feed remains unchanged throughout this deployment.
const uuidPattern = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i
function legacyProfiles(env) {
  return ['VLESS', 'VMess', 'Trojan'].map((name, index) => {
    const protocol = name.toLowerCase()
    const secret = (env[protocol.toUpperCase() + '_KEY'] || env.UUID || '').trim()
    if (protocol === 'trojan' ? !/^[a-zA-Z0-9._~-]{16,128}$/.test(secret) : !uuidPattern.test(secret)) {
      throw Error('Missing or invalid credential for ' + name)
    }
    return {
      protocol, secret, label: 'Koyeb 美国出口 · ' + name,
      path: '/' + protocol + '-argo', local: 13001 + index,
      port: protocol === 'vless' ? 8443 : 443
    }
  })
}

export function originalSubscription({ domain, edge, legacy: profiles }) {
  const records = profiles.map(({ protocol, label, secret, port, path }) => {
    const clientPath = path + '?ed=2560'
    if (protocol === 'vmess') {
      return 'vmess://' + b64(JSON.stringify({
        v: '2', ps: label, add: edge, port: String(port), id: secret, aid: '0',
        scy: 'auto', net: 'ws', type: 'none', host: domain, path: clientPath,
        tls: 'tls', sni: domain, fp: 'firefox'
      }))
    }
    const params = new URLSearchParams({
      security: 'tls', sni: domain, fp: 'firefox', type: 'ws', host: domain, path: clientPath
    })
    if (protocol === 'vless') params.set('encryption', 'none')
    return protocol + '://' + encodeURIComponent(secret) + '@' + edge + ':' +
      port + '?' + params + '#' + encodeURIComponent(label)
  })
  return b64(records.join('\n'))
}

function legacyInbounds(profiles) {
  return profiles.map(({ protocol, local, secret, path }) => ({
    listen: loopback, port: local, protocol,
    settings: {
      clients: [protocol === 'trojan' ? { password: secret } : { id: secret }],
      ...(protocol === 'vless' ? { decryption: 'none' } : {})
    },
    streamSettings: { network: 'ws', wsSettings: { path } }
  }))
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
  // Temporary preview credentials are used only for preflight checks.
  const { clientId, keys } = keyMaterial(env.PROFILE_SEED ?? randomBytes(32).toString('base64url'), domain)
  const legacy = legacyProfiles(env)
  const transports = {
    xhttp: { local: 13004, path: '/xhttp', ...keys('xhttp') },
    ws: { local: 13005, path: '/websocket', ...keys('ws') }
  }
  const profiles = [
    { network: 'xhttp', port: 443, label: 'XHTTP 443' },
    { network: 'xhttp', port: 8443, label: 'XHTTP 8443' },
    { network: 'ws', port: 443, label: 'WS 加密备用' }
  ].map(({ network, port, label }) => ({
    network, port, label: 'Koyeb 美国出口 · ' + label, id: clientId(network + '/' + port)
  }))
  const ports = [servicePort, tunnelPort, ...legacy.map(p => p.local), ...Object.values(transports).map(x => x.local)]
  if (new Set(ports).size !== ports.length) throw Error('Listener port collision')
  return { domain, subHost, edge, subPath: '/' + subPath, servicePort, tunnelPort, transports, profiles, legacy }
}

export function subscription({ domain, edge, profiles, transports }) {
  const records = profiles.map(({ network, label, id, port }) => {
    const { encryption, path } = transports[network]
    const params = new URLSearchParams({
      encryption, security: 'tls', sni: domain, fp: 'firefox', type: network, host: domain, path
    })
    if (network === 'xhttp') params.set('mode', 'packet-up')
    return 'vless://' + id + '@' + edge + ':' + port + '?' + params + '#' + encodeURIComponent(label)
  })
  return b64(records.join('\n'))
}

export function xrayConfig({ profiles, transports, tunnelPort, legacy }) {
  // No raw users. XHTTP uses dynamic request suffixes, WS has one exact path.
  const dispatcher = {
    listen: loopback, port: tunnelPort, protocol: 'vless',
    settings: {
      clients: [], decryption: 'none',
      fallbacks: [
        ...legacy.map(p => ({ path: p.path, dest: loopback + ':' + p.local })),
        { path: transports.ws.path, dest: loopback + ':' + transports.ws.local },
        { dest: loopback + ':' + transports.xhttp.local }
      ]
    }
  }
  const listeners = Object.entries(transports).map(([network, { local, decryption, path }]) => ({
    listen: loopback, port: local, protocol: 'vless',
    settings: {
      clients: profiles.filter(p => p.network === network).map(({ id }) => ({ id })), decryption
    },
    streamSettings: { network, [network + 'Settings']: { path } }
  }))
  return {
    log: { loglevel: 'none', access: 'none' },
    inbounds: [dispatcher, ...listeners, ...legacyInbounds(legacy)],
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
