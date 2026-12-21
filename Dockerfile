FROM node:22-bookworm-slim

WORKDIR /app

RUN apt-get update && apt-get install -y \
    python3 \
    make \
    g++ \
    && rm -rf /var/lib/apt/lists/*

COPY package*.json ./
RUN npm install

COPY server.js ./
COPY public ./public 

RUN mkdir /data && chown node:node /data
USER node

ENV HOST=0.0.0.0 \
    DB_PATH=/data/cofre.db

EXPOSE 3000
CMD ["node", "server.js"]