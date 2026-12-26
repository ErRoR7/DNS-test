FROM oven/bun:1.4.4-alpine AS builder
WORKDIR /app

COPY package.json bun.lock bunfig.toml tsconfig.base.json ./
COPY client/tsconfig.json client/
COPY server/tsconfig.json server/
RUN bun install --frozen-lockfile

COPY shared/ shared/
COPY client/ client/
COPY server/ server/
COPY drizzle/ drizzle/
COPY data.json ./

RUN bun run build:client && bun run build:server

FROM oven/bun:1.4.4-alpine
WORKDIR /app

ENV NODE_ENV=production
ENV PORT=3000
# Container-internal bind; docker-compose publishes it on loopback only.
ENV HOST=0.0.0.0
ENV DNS_TEST_DB=/data/app.db
# Writable scratch under the read-only rootfs (compose mounts tmpfs /tmp).
ENV HOME=/tmp

RUN mkdir -p /data && chown bun:bun /data

COPY --chown=bun:bun --from=builder /app/package.json ./
COPY --chown=bun:bun --from=builder /app/server/dist/index.js ./server/dist/index.js
COPY --chown=bun:bun --from=builder /app/client/dist ./client/dist
COPY --chown=bun:bun --from=builder /app/drizzle ./drizzle
COPY --chown=bun:bun --from=builder /app/data.json ./data.json

USER bun

EXPOSE 3000
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD bun -e "const r = await fetch('http://127.0.0.1:' + (process.env.PORT || 3000) + '/api/health'); process.exit(r.ok ? 0 : 1)"

CMD ["bun", "run", "server/dist/index.js"]
