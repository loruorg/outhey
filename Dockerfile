FROM node:26-bookworm-slim AS web
ENV ASTRO_TELEMETRY_DISABLED=1 DO_NOT_TRACK=1 CI=true
RUN npm install --global pnpm@12.6.0
WORKDIR /src
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN --mount=type=cache,target=/pnpm/store pnpm install --frozen-lockfile --store-dir=/pnpm/store
COPY web/ ./
RUN pnpm build

FROM caddy:2-alpine
COPY --from=web /src/dist /srv
COPY deploy/Caddyfile /etc/caddy/Caddyfile
EXPOSE 8080
