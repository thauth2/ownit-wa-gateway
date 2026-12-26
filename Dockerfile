FROM node:22-slim

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev

COPY index.js pay.js ./

RUN mkdir -p /data/sessions /data/data && chmod -R 777 /data

ENV NODE_ENV=production \
    NODE_OPTIONS="--max-old-space-size=384" \
    PORT=3000 \
    SESSIONS_DIR=/data/sessions \
    DATA_DIR=/data/data

EXPOSE 3000

CMD ["node", "index.js"]
