FROM node:24-slim

WORKDIR /app
COPY . .

# Install the locked production dependencies only
WORKDIR /app/backend
RUN npm ci --omit=dev

WORKDIR /app
ENV NODE_ENV=production
# The host can override the port by setting PORT
ENV PORT=8080
EXPOSE 8080

# The server never writes to disk, so it can run unprivileged
USER node

CMD ["node", "backend/server.js"]
