FROM node:22-alpine
WORKDIR /app
RUN npm install --no-audit --no-fund socket.io@2.5.1
COPY server.js .
USER node
CMD ["node", "server.js"]
