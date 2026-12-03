# syntax=docker/dockerfile:1

FROM node:22-bookworm-slim AS builder

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY tsconfig.json ./
COPY src ./src

RUN npm run build && npm prune --omit=dev

FROM node:22-bookworm-slim AS runtime

LABEL org.opencontainers.image.title="HestiaCP MCP" \
      org.opencontainers.image.description="Fail-closed TypeScript MCP server for HestiaCP and Linux host administration" \
      org.opencontainers.image.source="https://github.com/webxtekstudio/hestiacp-mcp" \
      org.opencontainers.image.licenses="MIT" \
      io.modelcontextprotocol.server.name="io.github.webxtekstudio/hestiacp-mcp"

WORKDIR /app

RUN apt-get update \
  && apt-get install -y --no-install-recommends openssh-client ca-certificates \
  && rm -rf /var/lib/apt/lists/*

ENV NODE_ENV=production

COPY --from=builder --chown=node:node /app/node_modules ./node_modules
COPY --from=builder --chown=node:node /app/dist ./dist
COPY --chown=node:node knowledge ./knowledge
COPY --chown=node:node docs ./docs
COPY --chown=node:node package.json LICENSE ./

USER node

ENTRYPOINT ["node", "dist/index.js"]
