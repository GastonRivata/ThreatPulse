# syntax=docker/dockerfile:1.7
# Imagen única con tres destinos: web, worker y migrate.

FROM node:22-bookworm-slim AS base
ENV PNPM_HOME=/pnpm PATH=/pnpm:$PATH NEXT_TELEMETRY_DISABLED=1
RUN corepack enable && apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app

FROM base AS build
COPY pnpm-lock.yaml pnpm-workspace.yaml package.json turbo.json tsconfig.base.json ./
COPY apps/web/package.json apps/web/
COPY apps/worker/package.json apps/worker/
COPY packages/core/package.json packages/core/
COPY packages/db/package.json packages/db/
COPY packages/connectors/package.json packages/connectors/
RUN --mount=type=cache,id=pnpm,target=/pnpm/store pnpm install --frozen-lockfile
COPY . .
# Valor de relleno: prisma generate y next build no se conectan a la base.
ENV DATABASE_URL=postgresql://build:build@localhost:5432/build
RUN pnpm turbo run build

# --- Migraciones (corre una vez y termina) ---
FROM build AS migrate
USER node
WORKDIR /app/packages/db
CMD ["./node_modules/.bin/prisma", "migrate", "deploy"]

# --- Worker de ingesta ---
FROM build AS worker
ENV NODE_ENV=production
USER node
CMD ["node", "apps/worker/dist/main.js"]

# --- Web (Next.js standalone) ---
FROM node:22-bookworm-slim AS web
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 PORT=3000 HOSTNAME=0.0.0.0
WORKDIR /app
COPY --from=build --chown=node:node /app/apps/web/.next/standalone ./
COPY --from=build --chown=node:node /app/apps/web/.next/static ./apps/web/.next/static
USER node
EXPOSE 3000
CMD ["node", "apps/web/server.js"]
