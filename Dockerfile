FROM node:24-bookworm-slim
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY server.js auth.js node-protocols.js node-sharing.js server-vault.js panel-safety.js reality-auto.js network-policy.js task-guard.js login.html ./
COPY public ./public
COPY scripts ./scripts
RUN mkdir -p /app/data && chown node:node /app/data
RUN chmod a+r /app/*.js /app/*.html /app/package*.json && chmod -R a+rX /app/public /app/scripts
USER node
ENV NODE_ENV=production HOST=0.0.0.0 PORT=3930
EXPOSE 3930
CMD ["node", "server.js"]
