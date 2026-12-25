FROM python:3.14-slim@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0

ARG HERMES_REF=789b19489a7006db4804c1f92ba24b3995e10291

LABEL org.opencontainers.image.title="XMuse Core (Hermes Agent)" \
      org.opencontainers.image.source="https://github.com/zerorone/XMuse" \
      org.opencontainers.image.licenses="MIT"

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    HERMES_HOME=/opt/data \
    HERMES_WRITE_SAFE_ROOT=/opt/data \
    HERMES_RUNTIME_DIR=/opt/hermes/tools \
    HERMES_PYTHON=/opt/hermes/.venv/bin/python \
    PATH="/opt/hermes/.venv/bin:${PATH}"

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      git \
      tini && \
    rm -rf /var/lib/apt/lists/*

RUN mkdir -p /opt/hermes /opt/data && \
    curl -fsSL "https://github.com/NousResearch/hermes-agent/archive/${HERMES_REF}.tar.gz" \
      | tar -xz --strip-components=1 -C /opt/hermes && \
    cd /opt/hermes && \
    python3 -m pm.build_env \
      --source /opt/hermes \
      --python /usr/local/bin/python3 \
      --cache /opt/hermes/uv-cache \
      --out /opt/hermes/.venv \
      --sealed && \
    rm -rf /opt/hermes/uv-cache /opt/hermes/.venv/.lock && \
    chmod 0644 /opt/hermes/tools/facts.json && \
    /opt/hermes/.venv/bin/python -c "import hermes_cli.main, agent, gateway.status" && \
    command -v hermes >/dev/null

RUN useradd -u 10000 -m -d /opt/data -s /bin/sh xmuse && \
    chown -R xmuse:xmuse /opt/data

WORKDIR /opt/hermes
USER xmuse
VOLUME ["/opt/data"]
EXPOSE 8080

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["hermes", "gateway", "run"]
