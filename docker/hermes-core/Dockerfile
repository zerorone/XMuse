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
    mkdir -p /opt/xmuse /opt/hermes/plugins/memory/xmuse-memory-gbrain && \
    chown -R xmuse:xmuse /opt/data

COPY --chown=xmuse:xmuse plugins/xmuse-memory-gbrain /opt/hermes/plugins/memory/xmuse-memory-gbrain
COPY --chown=xmuse:xmuse config/hermes/config.yaml.tmpl /opt/xmuse/config.yaml.tmpl
COPY --chown=xmuse:xmuse web /opt/xmuse/web
COPY --chmod=0755 docker/hermes-core/entrypoint.sh /opt/xmuse/entrypoint.sh

RUN /opt/hermes/.venv/bin/python -c "\
import importlib.util, pathlib, sys; \
sys.path.insert(0, '/opt/hermes'); \
pkg = pathlib.Path('/opt/hermes/plugins/memory/xmuse-memory-gbrain'); \
spec = importlib.util.spec_from_file_location('xmuse_memory_gbrain', pkg / '__init__.py', submodule_search_locations=[str(pkg)]); \
mod = importlib.util.module_from_spec(spec); sys.modules['xmuse_memory_gbrain'] = mod; spec.loader.exec_module(mod); \
cfg = mod.load_yaml_mapping(pathlib.Path('/opt/xmuse/config.yaml.tmpl').read_text(encoding='utf-8')); \
mod.assert_builtin_memory_disabled(cfg); \
from gateway.config_loader import merge_platform_sections; \
from gateway.config import PlatformConfig; \
merged = merge_platform_sections(cfg, cfg.get('gateway'), {}, also=frozenset({'qqbot'})); \
qq_raw = merged.get('qqbot') or {}; \
qq_cfg = PlatformConfig.from_dict(qq_raw); \
assert qq_cfg.enabled is False and not qq_cfg.extra.get('_enabled_explicit'), qq_raw; \
assert qq_cfg.extra.get('dm_policy') == 'pairing' and qq_cfg.extra.get('group_policy') == 'allowlist', qq_cfg.extra; \
sys.path.insert(0, '/opt/xmuse/web'); \
import server; \
assert callable(server.create_server)"

WORKDIR /opt/hermes
USER xmuse
VOLUME ["/opt/data"]
EXPOSE 8080 8642

ENTRYPOINT ["/usr/bin/tini", "--", "/opt/xmuse/entrypoint.sh"]
CMD ["hermes", "gateway", "run"]
