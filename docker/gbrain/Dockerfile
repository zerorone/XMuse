FROM oven/bun:1.4.4-slim@sha256:1846adf22496bd711036aae8be147e57bdebbaea2e5264e3e0b5af1db187d9a4

ARG GBRAIN_REPO=zerorone/gbrain
ARG GBRAIN_REF=aa9f1384a6ea3c8cff36b2b1fa886df7a7e70416

LABEL org.opencontainers.image.title="XMuse GBrain Daemon" \
      org.opencontainers.image.source="https://github.com/zerorone/XMuse" \
      org.opencontainers.image.licenses="MIT"

ENV DEBIAN_FRONTEND=noninteractive \
    GBRAIN_HOME=/data/gbrain \
    NODE_ENV=production

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      ca-certificates \
      curl && \
    rm -rf /var/lib/apt/lists/*

RUN mkdir -p /opt/gbrain /data/gbrain && \
    curl -fsSL "https://github.com/${GBRAIN_REPO}/archive/${GBRAIN_REF}.tar.gz" \
      | tar -xz --strip-components=1 -C /opt/gbrain

WORKDIR /opt/gbrain

RUN mkdir -p /opt/xmuse && \
    bun install --frozen-lockfile --production && \
    bun run src/cli.ts --help >/dev/null && \
    chown -R bun:bun /opt/gbrain /data/gbrain /opt/xmuse

COPY --chown=bun:bun --chmod=0755 bootstrap.mjs /opt/xmuse/bootstrap.mjs
COPY --chown=bun:bun --chmod=0755 maintenance.mjs /opt/xmuse/maintenance.mjs

USER bun
VOLUME ["/data/gbrain"]
EXPOSE 3131

CMD ["bun", "/opt/xmuse/bootstrap.mjs"]
