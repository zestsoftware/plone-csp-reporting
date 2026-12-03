# syntax=docker/dockerfile:1
ARG NODE_VERSION=26
FROM node:${NODE_VERSION}-alpine

LABEL org.opencontainers.image.title="plone-csp-reporting" \
      org.opencontainers.image.description="Counts the Content-Security-Policy reports of browsers and logs them per minute, for Plone sites behind Varnish and Traefik." \
      org.opencontainers.image.source="https://github.com/zestsoftware/plone-csp-reporting" \
      org.opencontainers.image.vendor="Zest Software" \
      org.opencontainers.image.licenses="MIT"

ENV NODE_ENV=production \
    PORT=8080

WORKDIR /app
# No dependencies: Node itself is enough.
COPY package.json ./
COPY src/ ./src/

USER node
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s \
    CMD ["node", "-e", "fetch('http://127.0.0.1:' + process.env.PORT + '/healthz').then((r) => process.exit(r.ok ? 0 : 1), () => process.exit(1))"]

CMD ["node", "src/server.js"]
