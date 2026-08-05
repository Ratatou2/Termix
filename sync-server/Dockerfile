# termix-sync
#
# Single stage, no build step, no npm install. Everything the server uses --
# HTTP, TLS, SQLite, AES-GCM -- ships inside the Node runtime, so there is no
# dependency tree to audit and nothing to compile.

FROM node:26-alpine

ENV NODE_ENV=production \
    DATA_DIR=/data \
    PORT=3000

WORKDIR /app

COPY src ./src

# The image itself carries no state; /data is the only writable location, which
# is what makes `read_only: true` viable at runtime.
RUN mkdir -p /data && chown -R node:node /data /app

USER node

VOLUME ["/data"]
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "src/server.mjs"]
