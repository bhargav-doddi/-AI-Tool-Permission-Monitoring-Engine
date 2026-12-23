ARG NODE_IMAGE=node:22-alpine
ARG NGINX_IMAGE=nginxinc/nginx-unprivileged:1.27-alpine

FROM ${NODE_IMAGE} AS builder

ARG VITE_API_BASE_URL=/api/v1
ENV VITE_API_BASE_URL=${VITE_API_BASE_URL} \
    PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1

WORKDIR /build

COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY index.html vite.config.js postcss.config.cjs tailwind.config.cjs ./
COPY src ./src

# Build Vite production bundle and derive matching connect-src security headers snippet.
RUN NODE_ENV=production npm run build \
    && test ! -f dist/.env \
    && node -e "const fs=require('fs'); const base=process.env.VITE_API_BASE_URL||'/api/v1'; let src=\"'self'\"; if(!base.startsWith('/')){ const u=new URL(base); if(u.protocol!=='https:') throw new Error('HTTPS required'); src+=' '+u.origin; } const csp=[\"default-src 'self'\",\"base-uri 'none'\",\"object-src 'none'\",\"frame-ancestors 'none'\",\"form-action 'self'\",\"script-src 'self'\",\"style-src 'self'\",\"img-src 'self' data:\",\"font-src 'self' data:\",'connect-src '+src].join('; '); const headers=[\"add_header X-Content-Type-Options \\\"nosniff\\\" always;\",\"add_header X-Frame-Options \\\"DENY\\\" always;\",\"add_header Referrer-Policy \\\"no-referrer\\\" always;\",\"add_header Permissions-Policy \\\"camera=(), microphone=(), geolocation=()\\\" always;\",\"add_header Cross-Origin-Opener-Policy \\\"same-origin\\\" always;\",\"add_header X-Permitted-Cross-Domain-Policies \\\"none\\\" always;\",'add_header Content-Security-Policy \"'+csp+'\" always;'].join('\n'); fs.writeFileSync('/build/security-headers.inc', headers+'\n');"

FROM ${NGINX_IMAGE} AS runtime

ARG BUILD_DATE=unknown
ARG VCS_REF=unknown
ARG IMAGE_VERSION=1.0.0

LABEL org.opencontainers.image.title="Permission Monitor Frontend UI" \
      org.opencontainers.image.description="Unprivileged static Nginx runtime for Permission Monitor React SPA" \
      org.opencontainers.image.version="${IMAGE_VERSION}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.revision="${VCS_REF}"

USER root
RUN rm -rf /usr/share/nginx/html/* /etc/nginx/conf.d/default.conf

COPY --chown=root:101 nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=builder --chown=root:101 /build/security-headers.inc /etc/nginx/conf.d/security-headers.inc
COPY --from=builder --chown=root:101 /build/dist /usr/share/nginx/html

RUN chmod -R a-w /usr/share/nginx/html /etc/nginx/conf.d/default.conf /etc/nginx/conf.d/security-headers.inc

USER 101:101

EXPOSE 8080

STOPSIGNAL SIGQUIT

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/healthz"]
