#!/bin/sh
set -eu

LISTEN_ADDR="127.0.0.1:${RPKG_ADMIN_PORT:-9112}"

if [ -n "${RPKG_DEP_BIN:-}" ] && [ -x "$RPKG_DEP_BIN" ] && "$RPKG_DEP_BIN" --has ddns >/dev/null 2>&1; then
  exec "$RPKG_DEP_BIN" ddns --sync --listen "$LISTEN_ADDR"
fi
if [ -n "${RPKG_BUILTIN_BOX:-}" ] && [ -x "$RPKG_BUILTIN_BOX" ] && "$RPKG_BUILTIN_BOX" --applet --has ddns >/dev/null 2>&1; then
  exec "$RPKG_BUILTIN_BOX" --applet ddns --sync --listen "$LISTEN_ADDR"
fi
if [ -n "${RPKG_SHARED_BOX:-}" ] && [ -x "$RPKG_SHARED_BOX" ] && "$RPKG_SHARED_BOX" --has ddns >/dev/null 2>&1; then
  exec "$RPKG_SHARED_BOX" ddns --sync --listen "$LISTEN_ADDR"
fi

BIN="${RPKG_RUNTIME_DIR:-/tmp/zteplus-ddns}/ddns"
if [ ! -x "$BIN" ]; then
  echo "ddns: 服务尚未运行，请先启动插件" >&2
  exit 1
fi
exec "$BIN" --sync --listen "$LISTEN_ADDR"
