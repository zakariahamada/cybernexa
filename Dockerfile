FROM node:20-alpine
ENV NODE_ENV=production
WORKDIR /app
COPY backend/package*.json ./
# لو package-lock.json موجود نستخدم npm ci (نسخ ثابتة ومتطابقة)، وإلا npm install
RUN if [ -f package-lock.json ]; then npm ci --omit=dev --no-audit --no-fund; else npm install --omit=dev --no-audit --no-fund; fi && npm cache clean --force
COPY backend/ ./
COPY *.html manifest.webmanifest ./public/
COPY css ./public/css
COPY js ./public/js
COPY icons ./public/icons
USER node
EXPOSE 5000
CMD ["node", "server.js"]
