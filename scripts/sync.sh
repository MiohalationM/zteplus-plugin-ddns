#!/bin/sh
set -eu

BIN="${RPKG_RUNTIME_DIR:-/tmp/zteplus-ddns}/ddns"
if [ ! -x "$BIN" ]; then
  echo "ddns: 服务尚未运行，请先启动插件" >&2
  exit 1
fi
exec "$BIN" --sync --listen 127.0.0.1:9112
