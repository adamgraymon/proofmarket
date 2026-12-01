FROM node:20-alpine
WORKDIR /app
COPY package.json ./
COPY src ./src
COPY public ./public
COPY scripts ./scripts
COPY test ./test
RUN mkdir -p /app/data && chown -R node:node /app/data && chmod -R a-w /app/src /app/public /app/scripts /app/test
USER node
EXPOSE 3500
ENV NODE_ENV=production
CMD ["node", "src/server.js"]
