#!/bin/sh
set -eu

HERMES_HOME_DIR="${HERMES_HOME:-/opt/data}"
CONFIG_PATH="${HERMES_HOME_DIR}/config.yaml"
TEMPLATE_PATH="${XMUSE_CONFIG_TEMPLATE:-/opt/xmuse/config.yaml.tmpl}"
API_KEY_FILE="${API_SERVER_KEY_FILE:-/opt/xmuse/api-auth/api_server.key}"
PYTHON_BIN="${HERMES_PYTHON:-/opt/hermes/.venv/bin/python}"
MEMORY_PLUGIN_DIR="${XMUSE_MEMORY_PLUGIN_DIR:-/opt/hermes/plugins/memory/xmuse-memory-gbrain}"

mkdir -p "${HERMES_HOME_DIR}"

if [ ! -f "${CONFIG_PATH}" ] && [ -f "${TEMPLATE_PATH}" ]; then
  cp "${TEMPLATE_PATH}" "${CONFIG_PATH}"
fi

# Ensure Hermes API server always has a strong (>=16 chars, non-placeholder) API_SERVER_KEY.
if [ -z "${API_SERVER_KEY:-}" ]; then
  API_SERVER_KEY="$("${PYTHON_BIN}" - "${API_KEY_FILE}" <<'PY'
import os, secrets, sys
from pathlib import Path

key_path = Path(sys.argv[1])
key_path.parent.mkdir(parents=True, exist_ok=True)
if key_path.is_file():
    val = key_path.read_text(encoding="utf-8").strip()
    if len(val) >= 32:
        print(val, end="")
        raise SystemExit(0)
val = secrets.token_hex(32)
tmp = key_path.with_suffix(".tmp")
tmp.write_text(f"{val}\n", encoding="utf-8")
os.chmod(tmp, 0o644)
tmp.replace(key_path)
print(val, end="")
PY
)"
  export API_SERVER_KEY
fi

# Enforce I1 invariant fail-fast before Hermes starts: built-in mutable memory off + provider exclusively xmuse-memory-gbrain.
# Also idempotently ensure `vault.xmuse_vault.enabled: true` when upgrading an existing config.yaml.
if [ -f "${CONFIG_PATH}" ]; then
  "${PYTHON_BIN}" - "${CONFIG_PATH}" "${MEMORY_PLUGIN_DIR}" <<'PY'
import importlib.util
import sys
from pathlib import Path

cfg_path = Path(sys.argv[1])
pkg = Path(sys.argv[2])
spec = importlib.util.spec_from_file_location(
    "xmuse_memory_gbrain",
    pkg / "__init__.py",
    submodule_search_locations=[str(pkg)],
)
mod = importlib.util.module_from_spec(spec)
sys.modules["xmuse_memory_gbrain"] = mod
spec.loader.exec_module(mod)
raw = cfg_path.read_text(encoding="utf-8")
data = mod.load_yaml_mapping(raw)
mod.assert_builtin_memory_disabled(data)

vault_cfg = data.get("vault")
xmuse_vault_cfg = vault_cfg.get("xmuse_vault") if isinstance(vault_cfg, dict) else None
has_xmuse_vault_enabled = isinstance(xmuse_vault_cfg, dict) and xmuse_vault_cfg.get("enabled") is True

plugins_cfg = data.get("plugins")
enabled_plugins = plugins_cfg.get("enabled") if isinstance(plugins_cfg, dict) else None
required_plugins = ("xmuse-browser", "xmuse-proxy-concord")
has_required_plugins = isinstance(enabled_plugins, list) and all(
    name in enabled_plugins for name in required_plugins
)

if not has_xmuse_vault_enabled or not has_required_plugins:
    from ruamel.yaml import YAML

    yaml = YAML()
    yaml.preserve_quotes = True
    doc = yaml.load(raw) or {}
    if not isinstance(doc.get("vault"), dict):
        doc["vault"] = {}
    if not isinstance(doc["vault"].get("xmuse_vault"), dict):
        doc["vault"]["xmuse_vault"] = {}
    doc["vault"]["xmuse_vault"]["enabled"] = True
    if not isinstance(doc.get("plugins"), dict):
        doc["plugins"] = {}
    if not isinstance(doc["plugins"].get("enabled"), list):
        doc["plugins"]["enabled"] = []
    for plugin_name in required_plugins:
        if plugin_name not in doc["plugins"]["enabled"]:
            doc["plugins"]["enabled"].append(plugin_name)
    tmp = cfg_path.with_suffix(".yaml.tmp")
    with tmp.open("w", encoding="utf-8") as fh:
        yaml.dump(doc, fh)
    tmp.replace(cfg_path)
PY
fi

# Optional mobile QQ chat delegates plugin installation and recovery to Hermes gateway startup
# (gateway.run_startup.recover_left_core_at_gateway_start). Only surface a redacted notice on
# half-configured credentials so neither QQ_APP_ID nor QQ_CLIENT_SECRET is ever echoed to logs.
if [ -n "${QQ_APP_ID:-}" ] && [ -z "${QQ_CLIENT_SECRET:-}" ]; then
  echo "[xmuse-core] INFO: QQ_APP_ID is set without QQ_CLIENT_SECRET; qqbot will stay idle." >&2
elif [ -z "${QQ_APP_ID:-}" ] && [ -n "${QQ_CLIENT_SECRET:-}" ]; then
  echo "[xmuse-core] INFO: QQ_CLIENT_SECRET is set without QQ_APP_ID; qqbot will stay idle." >&2
fi

# Keep the private control socket off the virtiofs data mount.
XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/tmp/hermes-runtime}"
mkdir -p "$XDG_RUNTIME_DIR"
chmod 0700 "$XDG_RUNTIME_DIR"
export XDG_RUNTIME_DIR

exec "$@"
