# syntax=docker/dockerfile:1
# Stage 1: builder — install npm dependencies
FROM node:22-alpine AS builder

WORKDIR /app

COPY package*.json ./
RUN npm ci --only=production && npm cache clean --force

# Stage 2: runtime — non-root user, minimal footprint
FROM node:22-alpine AS runtime

RUN addgroup -S appgroup && adduser -S appuser -G appgroup -h /app -s /sbin/nologin

WORKDIR /app

COPY --from=builder /usr/local/lib/node_modules /usr/local/lib/node_modules
COPY --from=builder /app/node_modules ./node_modules

COPY --chown=appuser:appgroup package*.json ./
COPY --chown=appuser:appgroup . .

EXPOSE 3000

USER appuser

CMD ["npm", "run", "dev", "--", "--host", "0.0.0.0"]
