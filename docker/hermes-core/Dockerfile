FROM python:3.14-slim@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0

ARG HERMES_REPO=zerorone/hermes-agent
ARG HERMES_REF=0e1771540f963b22b9461432bab426c00d7515c6

LABEL org.opencontainers.image.title="XMuse Core (Hermes Agent)" \
      org.opencontainers.image.source="https://github.com/zerorone/XMuse" \
      org.opencontainers.image.licenses="MIT"

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    HERMES_HOME=/opt/data \
    HERMES_WRITE_SAFE_ROOT=/opt/data \
    HERMES_RUNTIME_DIR=/opt/hermes/tools \
    HERMES_PYTHON=/opt/hermes/.venv/bin/python \
    PYTHONPATH="/opt/hermes:/opt/xmuse/pydeps" \
    XDG_RUNTIME_DIR="/tmp/hermes-runtime" \
    PATH="/opt/hermes/.venv/bin:${PATH}"

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      git \
      tini && \
    rm -rf /var/lib/apt/lists/*

RUN mkdir -p /opt/hermes /opt/data /opt/xmuse/pydeps && \
    curl -fsSL "https://github.com/${HERMES_REPO}/archive/${HERMES_REF}.tar.gz" \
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
    /usr/local/bin/python3 -m pip install --no-cache-dir --upgrade --target /opt/xmuse/pydeps \
      "psycopg[binary]" \
      "python-telegram-bot" \
      "patchright" && \
    /usr/local/bin/python3 -m pip install --no-cache-dir --upgrade --no-deps --target /opt/xmuse/pydeps \
      "exa-py" \
      "firecrawl-py" \
      "nest-asyncio" && \
    /opt/hermes/.venv/bin/python -P -c "import hermes_cli.main, agent, gateway.status, psycopg, patchright, exa_py, firecrawl, nest_asyncio, openai; from exa_py import Exa; from firecrawl import Firecrawl; assert openai.__file__ and openai.__file__.startswith('/opt/hermes/.venv/'), openai.__file__" && \
    command -v hermes >/dev/null

RUN useradd -u 10000 -m -d /opt/data -s /bin/sh xmuse && \
    mkdir -p "$XDG_RUNTIME_DIR" && \
    chown xmuse:xmuse "$XDG_RUNTIME_DIR" && \
    chmod 0700 "$XDG_RUNTIME_DIR" && \
    mkdir -p /opt/xmuse /opt/hermes/plugins/memory/xmuse-memory-gbrain /opt/hermes/plugins/xmuse-vault-cards /opt/hermes/plugins/xmuse-browser /opt/hermes/plugins/xmuse-proxy-concord /opt/hermes/plugins/xmuse-web-research && \
    chown -R xmuse:xmuse /opt/data

COPY --chown=xmuse:xmuse plugins/xmuse-memory-gbrain /opt/hermes/plugins/memory/xmuse-memory-gbrain
COPY --chown=xmuse:xmuse plugins/xmuse-vault-cards /opt/hermes/plugins/xmuse-vault-cards
COPY --chown=xmuse:xmuse plugins/xmuse-browser /opt/hermes/plugins/xmuse-browser
COPY --chown=xmuse:xmuse plugins/xmuse-proxy-concord /opt/hermes/plugins/xmuse-proxy-concord
COPY --chown=xmuse:xmuse plugins/xmuse-web-research /opt/hermes/plugins/xmuse-web-research
COPY --chown=xmuse:xmuse services/xmuse-token-proxy /opt/xmuse/token-proxy
COPY --chown=xmuse:xmuse services/xmuse-arbiter /opt/xmuse/arbiter
COPY --chown=xmuse:xmuse migrations /opt/xmuse/migrations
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
assert cfg.get('vault', {}).get('xmuse_vault', {}).get('enabled') is True, cfg.get('vault'); \
from gateway.config_loader import merge_platform_sections; \
from gateway.config import PlatformConfig; \
import telegram, telegram.ext; \
from plugins.platforms.telegram import adapter as _tg_adapter; \
assert _tg_adapter.TELEGRAM_AVAILABLE is True; \
merged = merge_platform_sections(cfg, cfg.get('gateway'), {}, also=frozenset({'qqbot', 'telegram'})); \
qq_raw = merged.get('qqbot') or {}; \
qq_cfg = PlatformConfig.from_dict(qq_raw); \
assert qq_cfg.enabled is False and not qq_cfg.extra.get('_enabled_explicit'), qq_raw; \
assert qq_cfg.extra.get('dm_policy') == 'pairing' and qq_cfg.extra.get('group_policy') == 'allowlist', qq_cfg.extra; \
tg_cfg = PlatformConfig.from_dict(merged['telegram']); \
assert tg_cfg.enabled is False and not tg_cfg.extra.get('_enabled_explicit'), tg_cfg.extra; \
assert tg_cfg.extra.get('dm_policy') == 'pairing' and tg_cfg.extra.get('group_policy') == 'allowlist', tg_cfg.extra; \
vpkg = pathlib.Path('/opt/hermes/plugins/xmuse-vault-cards'); \
vspec = importlib.util.spec_from_file_location('xmuse_vault_cards', vpkg / '__init__.py', submodule_search_locations=[str(vpkg)]); \
vmod = importlib.util.module_from_spec(vspec); sys.modules['xmuse_vault_cards'] = vmod; vspec.loader.exec_module(vmod); \
from agent.vault_backends.base import LoginBackend; \
from agent.vault_backends.plugin import PluginLoginBackend; \
from agent.vault_backend_registry import static_name; \
backend = vmod.XMuseVaultLoginBackend(); \
assert isinstance(backend, LoginBackend); \
assert static_name(backend) == 'xmuse_vault'; \
wrapped = PluginLoginBackend(static_name(backend), backend); \
assert wrapped.prefix == 'xmuse_vault:'; \
from plugins.platforms.email import xoauth2 as _email_xoauth2; \
assert callable(_email_xoauth2.fetch_vault_access_token) and callable(_email_xoauth2.resolve_egress_proxy_url); \
pspec = importlib.util.spec_from_file_location('xmuse_token_proxy_server', '/opt/xmuse/token-proxy/server.py'); \
proxy_server = importlib.util.module_from_spec(pspec); pspec.loader.exec_module(proxy_server); \
assert callable(proxy_server.build_app_from_env); \
sys.path.insert(0, '/opt/xmuse/arbiter'); \
aspec = importlib.util.spec_from_file_location('xmuse_arbiter_server', '/opt/xmuse/arbiter/server.py'); \
arbiter_server = importlib.util.module_from_spec(aspec); aspec.loader.exec_module(arbiter_server); \
assert callable(arbiter_server.build_server_from_env); \
bpkg = pathlib.Path('/opt/hermes/plugins/xmuse-browser'); \
bspec = importlib.util.spec_from_file_location('xmuse_browser', bpkg / '__init__.py', submodule_search_locations=[str(bpkg)]); \
bmod = importlib.util.module_from_spec(bspec); sys.modules['xmuse_browser'] = bmod; bspec.loader.exec_module(bmod); \
assert callable(bmod.register) and 'get_cookies' in bmod.FORBIDDEN_TOOL_NAMES; \
epkg = pathlib.Path('/opt/hermes/plugins/xmuse-proxy-concord'); \
espec = importlib.util.spec_from_file_location('xmuse_proxy_concord', epkg / '__init__.py', submodule_search_locations=[str(epkg)]); \
emod = importlib.util.module_from_spec(espec); sys.modules['xmuse_proxy_concord'] = emod; espec.loader.exec_module(emod); \
assert callable(emod.register) and 'egress_select_slot' in emod.ALLOWED_TOOL_NAMES; \
assert 'xmuse-proxy-concord' in (cfg.get('plugins', {}).get('enabled') or []), cfg.get('plugins'); \
rpkg = pathlib.Path('/opt/hermes/plugins/xmuse-web-research'); \
rspec = importlib.util.spec_from_file_location('xmuse_web_research', rpkg / '__init__.py', submodule_search_locations=[str(rpkg)]); \
rmod = importlib.util.module_from_spec(rspec); sys.modules['xmuse_web_research'] = rmod; rspec.loader.exec_module(rmod); \
assert callable(rmod.register) and rmod.ALLOWED_TOOL_NAMES == frozenset({'web_research'}); \
_rtools = {}; \
rmod.register(type('_SmokeCtx', (), {'register_tool': lambda self, **kw: _rtools.__setitem__(kw['name'], kw)})()); \
assert set(_rtools) == {'web_research'} and _rtools['web_research']['toolset'] == 'xmuse-web-research', _rtools; \
assert 'xmuse-web-research' in (cfg.get('plugins', {}).get('enabled') or []), cfg.get('plugins'); \
assert not (cfg.get('web') or {}).get('backend') and not (cfg.get('web') or {}).get('search_backend'), cfg.get('web'); \
wspec = importlib.util.spec_from_file_location('xmuse_web_server', '/opt/xmuse/web/server.py'); \
web_server = importlib.util.module_from_spec(wspec); wspec.loader.exec_module(web_server); \
assert callable(web_server.create_server)"

WORKDIR /opt/hermes
USER xmuse
VOLUME ["/opt/data"]
EXPOSE 8080 8642 8650 8660

ENTRYPOINT ["/usr/bin/tini", "--", "/opt/xmuse/entrypoint.sh"]
CMD ["hermes", "gateway", "run"]
