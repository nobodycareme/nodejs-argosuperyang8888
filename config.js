import { isIPv4 } from 'node:net'

const loopback = '127.0.0.1'
const uuidPattern = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i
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

// One set of records generates both the WS inbounds and the client subscription.
export function settings(env) {
  const domain = host(env.ARGO_DOMAIN?.trim(), 'ARGO_DOMAIN')
  const subHost = host(env.SUB_HOST || 'sub.' + domain.split('.').slice(1).join('.'), 'SUB_HOST')
  const edge = env.EDGE_IP || '104.17.131.67'
  if (!isIPv4(edge)) throw Error('Invalid EDGE_IP')
  const subPath = (env.SUB_PATH || 'sub').replace(/^\/+/, '')
  if (!/^[A-Za-z0-9_-]{1,192}$/.test(subPath)) throw Error('Invalid SUB_PATH')
  const servicePort = port(env.PORT || 3000)
  const tunnelPort = port(env.ARGO_PORT || 8001)
  const profiles = ['VLESS', 'VMess', 'Trojan'].map((name, index) => {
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
  if (new Set([servicePort, tunnelPort, ...profiles.map(p => p.local)]).size !== 5) {
    throw Error('Listener port collision')
  }
  return { domain, subHost, edge, subPath: '/' + subPath, servicePort, tunnelPort, profiles }
}

export function subscription({ domain, edge, profiles }) {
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

export function xrayConfig({ profiles, tunnelPort }) {
  // No raw users. Only the three WS paths can reach an authenticated inbound.
  const dispatcher = {
    listen: loopback, port: tunnelPort, protocol: 'vless',
    settings: {
      clients: [], decryption: 'none',
      fallbacks: profiles.map(p => ({ path: p.path, dest: loopback + ':' + p.local }))
    }
  }
  const listeners = profiles.map(({ protocol, local, secret, path }) => ({
    listen: loopback, port: local, protocol,
    settings: {
      clients: [protocol === 'trojan' ? { password: secret } : { id: secret }],
      ...(protocol === 'vless' ? { decryption: 'none' } : {})
    },
    streamSettings: { network: 'ws', wsSettings: { path } }
  }))
  return {
    log: { loglevel: 'none', access: 'none' },
    inbounds: [dispatcher, ...listeners],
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
