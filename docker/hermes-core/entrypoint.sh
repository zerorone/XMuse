#!/bin/sh
set -eu

HERMES_HOME_DIR="${HERMES_HOME:-/opt/data}"
CONFIG_PATH="${HERMES_HOME_DIR}/config.yaml"
TEMPLATE_PATH="/opt/xmuse/config.yaml.tmpl"
API_KEY_FILE="${API_SERVER_KEY_FILE:-/opt/xmuse/api-auth/api_server.key}"

mkdir -p "${HERMES_HOME_DIR}"

if [ ! -f "${CONFIG_PATH}" ] && [ -f "${TEMPLATE_PATH}" ]; then
  cp "${TEMPLATE_PATH}" "${CONFIG_PATH}"
fi

# Ensure Hermes API server always has a strong (>=16 chars, non-placeholder) API_SERVER_KEY.
if [ -z "${API_SERVER_KEY:-}" ]; then
  API_SERVER_KEY="$(/opt/hermes/.venv/bin/python - "${API_KEY_FILE}" <<'PY'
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
if [ -f "${CONFIG_PATH}" ]; then
  /opt/hermes/.venv/bin/python - "${CONFIG_PATH}" <<'PY'
import importlib.util
import sys
from pathlib import Path

cfg_path = Path(sys.argv[1])
pkg = Path("/opt/hermes/plugins/memory/xmuse-memory-gbrain")
spec = importlib.util.spec_from_file_location(
    "xmuse_memory_gbrain",
    pkg / "__init__.py",
    submodule_search_locations=[str(pkg)],
)
mod = importlib.util.module_from_spec(spec)
sys.modules["xmuse_memory_gbrain"] = mod
spec.loader.exec_module(mod)
data = mod.load_yaml_mapping(cfg_path.read_text(encoding="utf-8"))
mod.assert_builtin_memory_disabled(data)
PY
fi

exec "$@"
