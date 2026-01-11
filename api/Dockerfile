FROM node:20-alpine

WORKDIR /app

COPY package*.json ./
RUN npm ci --only=production

COPY server.js .
COPY add-user.js .

# Data directory will be mounted as volume
RUN mkdir -p /app/data

EXPOSE 3456

CMD ["node", "server.js"]
