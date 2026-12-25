#!/bin/sh
set -eu

HERMES_HOME_DIR="${HERMES_HOME:-/opt/data}"
CONFIG_PATH="${HERMES_HOME_DIR}/config.yaml"
TEMPLATE_PATH="/opt/xmuse/config.yaml.tmpl"

mkdir -p "${HERMES_HOME_DIR}"

if [ ! -f "${CONFIG_PATH}" ] && [ -f "${TEMPLATE_PATH}" ]; then
  cp "${TEMPLATE_PATH}" "${CONFIG_PATH}"
fi

# Enforce I1 invariant fail-fast before Hermes starts: built-in mutable memory must remain disabled.
if [ -f "${CONFIG_PATH}" ]; then
  /opt/hermes/.venv/bin/python - "${CONFIG_PATH}" <<'PY'
import importlib.util
import sys
from pathlib import Path
import yaml

cfg_path = Path(sys.argv[1])
data = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
pkg = Path("/opt/hermes/plugins/memory/xmuse-memory-gbrain")
spec = importlib.util.spec_from_file_location(
    "xmuse_memory_gbrain",
    pkg / "__init__.py",
    submodule_search_locations=[str(pkg)],
)
mod = importlib.util.module_from_spec(spec)
sys.modules["xmuse_memory_gbrain"] = mod
spec.loader.exec_module(mod)
mod.assert_builtin_memory_disabled(data)
PY
fi

exec "$@"
