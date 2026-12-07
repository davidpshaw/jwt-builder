# syntax=docker/dockerfile:1
# check=skip=SecretsUsedInArgOrEnv
FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json ./
COPY src ./src
RUN npm run build

FROM node:22-alpine
RUN apk add --no-cache openssl \
 && mkdir -p /data/keys \
 && chown node:node /data/keys
ENV NODE_ENV=production KEY_DIR=/data/keys PORT=3000
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY --from=build /app/dist ./dist
COPY public ./public
COPY --chmod=755 docker/entrypoint.sh ./docker/entrypoint.sh
# /app stays root-owned (read-only to the app); only the key volume is writable by node.
USER node
VOLUME /data/keys
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s CMD wget -qO- http://127.0.0.1:3000/healthz || exit 1
ENTRYPOINT ["/app/docker/entrypoint.sh"]
CMD ["node", "dist/index.js"]
