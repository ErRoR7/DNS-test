FROM oven/bun:1-alpine AS builder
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

FROM oven/bun:1-alpine
WORKDIR /app

ENV NODE_ENV=production
ENV PORT=3000
ENV HOST=0.0.0.0
ENV DNS_TEST_DB=/data/app.db

RUN mkdir -p /data

COPY --from=builder /app/package.json ./
COPY --from=builder /app/server/dist/index.js ./server/dist/index.js
COPY --from=builder /app/client/dist ./client/dist
COPY --from=builder /app/drizzle ./drizzle
COPY --from=builder /app/data.json ./data.json

EXPOSE 3000
VOLUME ["/data"]

CMD ["bun", "run", "server/dist/index.js"]
