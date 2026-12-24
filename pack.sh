#!/usr/bin/env bash
# Deterministically builds, packs, and dual-verifies the official ddns .rpkg plugin.
set -euo pipefail
umask 077

export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOTELEMETRY=off

PLUGIN_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="${ZTEPLUS_ROOT:-$(cd "${PLUGIN_DIR}/../.." && pwd)}"
OUT_PKG="${1:-${PLUGIN_DIR}/ddns-1.0.1-arm64.rpkg}"
PUB_KEY="${RPKG_PUB_KEY:-}"
SIGN_KEY="${RPKG_SIGN_KEY:-}"

SCRATCH="$(mktemp -d)"
trap 'rm -rf -- "${SCRATCH}"' EXIT

PYTHON="$(command -v python3)"
command -v xz >/dev/null 2>&1 || { echo "pack.sh: xz is required" >&2; exit 1; }

echo "[1/4] Building rpkg CLI and arm64 ddns binary..."
(
  cd "${REPO_ROOT}/src/zteplus"
  go build -trimpath -buildvcs=false -o "${SCRATCH}/rpkg" ./cmd/rpkg
)
(
  cd "${PLUGIN_DIR}"
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false \
    -ldflags="-s -w" -o "${SCRATCH}/ddns" ./cmd/ddns
)

echo "[2/4] Compressing binary with xz -9e --lzma2=dict=2MiB --check=crc32..."
xz -9e --lzma2=dict=2MiB --check=crc32 -c "${SCRATCH}/ddns" > "${SCRATCH}/ddns.xz"

echo "[3/4] Packing deterministic .rpkg archive..."
PACK_ARGS=(
  pack
  -manifest "${PLUGIN_DIR}/manifest.json"
  -format tar
  -asset "bin/run.sh=${PLUGIN_DIR}/bin/run.sh"
  -asset "bin/ddns.xz=${SCRATCH}/ddns.xz"
  -asset "scripts/sync.sh=${PLUGIN_DIR}/scripts/sync.sh"
  -asset "README.md=${PLUGIN_DIR}/README.md"
  -out "${OUT_PKG}"
)
if [[ -n "${SIGN_KEY}" ]]; then
  PACK_ARGS+=(-key "${SIGN_KEY}")
fi
"${SCRATCH}/rpkg" "${PACK_ARGS[@]}" > "${SCRATCH}/packed.json"

echo "[4/4] Dual-verifying with Go rpkg and Python verify_rpkg.py..."
GO_VERIFY_ARGS=(verify -in "${OUT_PKG}")
PY_VERIFY_ARGS=(--in "${OUT_PKG}")
if [[ -n "${PUB_KEY}" ]]; then
  GO_VERIFY_ARGS+=(-pub "${PUB_KEY}")
  PY_VERIFY_ARGS+=(--pub "${PUB_KEY}")
fi
"${SCRATCH}/rpkg" "${GO_VERIFY_ARGS[@]}" > "${SCRATCH}/go-verified.json"
env -i HOME="${SCRATCH}" PATH='' "${PYTHON}" -I -B -S \
  "${REPO_ROOT}/tools/verify_rpkg.py" "${PY_VERIFY_ARGS[@]}" > "${SCRATCH}/py-verified.json"

SIZE="$(wc -c < "${OUT_PKG}" | tr -d ' ')"
BIN_SIZE="$(wc -c < "${SCRATCH}/ddns" | tr -d ' ')"
XZ_SIZE="$(wc -c < "${SCRATCH}/ddns.xz" | tr -d ' ')"
echo "Packed ${OUT_PKG} (${SIZE} B; arm64 ELF ${BIN_SIZE} B, xz ${XZ_SIZE} B)"
