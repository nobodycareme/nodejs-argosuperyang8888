FROM ghcr.io/xtls/xray-core:26.12.31@sha256:71e6e870069197b572761ebcb3c528778c1b9cde7c72e6cdc9afea9e9ab0abd5 AS xray
FROM cloudflare/cloudflared:2026.12.2@sha256:1984c699f48667554b8249e4f4953bf3d217ec20a9f6974a3770fb79712087e4 AS tunnel
FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f
WORKDIR /app
COPY --from=xray /usr/local/bin/xray /usr/local/bin/xray
COPY --from=tunnel /usr/local/bin/cloudflared /usr/local/bin/cloudflared
COPY package.json index.js config.js ./
USER node
EXPOSE 3000
CMD ["node", "index.js"]
