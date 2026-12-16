# PhishGuard frontend — multi-stage production build (x86_64 & ARM64).
# Node 22: Vite 8 requires ^20.19 || >=22.12 (node:18 was too old).
FROM node:22-alpine AS build
WORKDIR /app

# Reproducible install from committed lockfile
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY . .
RUN npm run build

FROM nginx:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html

# nginx runs as root master + unprivileged worker by default; drop to
# nginx user is handled by the official image entrypoint conventions.
EXPOSE 80
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1/ || exit 1
CMD ["nginx", "-g", "daemon off;"]
