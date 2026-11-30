FROM node:22.23.5-alpine

WORKDIR /srv/app

# All dependencies, dev ones included: Next reads next.config.ts at start, and
# `npm run portal:totp` is run from a shell in this container.
COPY package.json package-lock.json ./
RUN npm ci

COPY . .
# Compiles the backend to dist/ and builds the portal, whose rewrites bake in
# the backend's address (127.0.0.1:3001, inside this container).
RUN npm run build

ENV NODE_ENV=production
# The SQLite database lives on a volume, so it survives a rebuild. Created here
# so the volume starts out owned by the user the app runs as.
ENV DB_PATH=/data/mcp-governance.sqlite
RUN mkdir -p /data && chown node:node /data

USER node

# Only the portal is published to the proxy; the backend listens on loopback
# and is reached through the portal's rewrites.
EXPOSE 3000
# /healthz is answered by the backend through the portal, so this passes only
# when both halves are up. A deploy waits on it and rolls back without it.
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s \
  CMD wget -qO- http://127.0.0.1:3000/healthz > /dev/null || exit 1

# Runs both halves and exits if either does, so the restart policy restarts
# the pair rather than leaving half an app up.
CMD ["node", "scripts/run-stack.mjs", "start"]
