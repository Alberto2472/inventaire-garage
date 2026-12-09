FROM node:22-alpine
WORKDIR /app
COPY server.js index.html qrcode.js manifest.json ./
ENV NODE_ENV=production DATA_DIR=/data PORT=3000
RUN mkdir -p /data && chown -R node:node /data /app
USER node
VOLUME /data
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:3000/healthz || exit 1
CMD ["node", "server.js"]
