FROM node:24-alpine AS base

ENV PNPM_HOME="/pnpm"
ENV PATH="$PNPM_HOME:$PATH"
ENV NEXT_TELEMETRY_DISABLED=1

RUN corepack enable && corepack prepare pnpm@10.19.0 --activate
WORKDIR /app

FROM base AS dependencies
COPY package.json pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile

FROM base AS builder
# Public API origin. Client components fetch directly against it, and
# NEXT_PUBLIC_* values are inlined into the browser bundle at build time —
# so this must be a real, browser-reachable URL supplied by the deploy path.
# It is deliberately absent as an ENV on the runner stage: the value has to be
# baked in, not provided at runtime, or the client bundle ships without it.
ARG NEXT_PUBLIC_VORSYGHTA_API_URL=http://localhost:8000
ENV NEXT_PUBLIC_VORSYGHTA_API_URL=$NEXT_PUBLIC_VORSYGHTA_API_URL
COPY --from=dependencies /app/node_modules ./node_modules
COPY . .
RUN pnpm build

FROM node:24-alpine AS runner
WORKDIR /app

ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1
ENV HOSTNAME=0.0.0.0
ENV PORT=3000

RUN addgroup --system --gid 1001 nodejs && adduser --system --uid 1001 nextjs

COPY --from=builder --chown=nextjs:nodejs /app/.next/standalone ./
COPY --from=builder --chown=nextjs:nodejs /app/.next/static ./.next/static
COPY --from=builder --chown=nextjs:nodejs /app/public ./public

USER nextjs
EXPOSE 3000

CMD ["node", "server.js"]
