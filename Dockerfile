FROM node:20-alpine
WORKDIR /app
COPY package.json ./
COPY src ./src
COPY public ./public
COPY scripts ./scripts
COPY test ./test
RUN mkdir -p /app/data && chown -R node:node /app/data && chmod -R a-w /app/src /app/public /app/scripts /app/test
USER node
ENV NODE_ENV=production
ENV PORT=3500
EXPOSE 3500
CMD ["node", "src/server.js"]
