#!/usr/bin/env bash
# Deterministically builds, packs, and dual-verifies the official ddns .rpkg plugin (standalone & -shared.rpkg).
set -euo pipefail
umask 077

export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOTELEMETRY=off

PLUGIN_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="${ZTEPLUS_ROOT:-$(cd "${PLUGIN_DIR}/../.." && pwd)}"
VERIFY_PY="${REPO_ROOT}/tools/verify_rpkg.py"
if [[ ! -f "${VERIFY_PY}" ]]; then
  VERIFY_PY="${PLUGIN_DIR}/tools/verify_rpkg.py"
fi
PUB_KEY="${RPKG_PUB:-${RPKG_PUB_KEY:-}}"
SIGN_KEY="${RPKG_KEY:-${RPKG_SIGN_KEY:-}}"
PYTHON="$(command -v python3)"
VERSION="$("${PYTHON}" -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "${PLUGIN_DIR}/manifest.json")"

MODE="standalone"
OUT_ARG=""
if [[ "${1:-}" == "--shared" ]]; then
  MODE="shared"
  OUT_ARG="${2:-}"
elif [[ "${1:-}" == "--all" ]]; then
  MODE="all"
  OUT_ARG="${2:-${PLUGIN_DIR}}"
elif [[ -n "${1:-}" ]]; then
  OUT_ARG="$1"
fi

SCRATCH="$(mktemp -d)"
trap 'rm -rf -- "${SCRATCH}"' EXIT

(
  cd "${REPO_ROOT}/src/zteplus"
  go build -trimpath -buildvcs=false -o "${SCRATCH}/rpkg" ./cmd/rpkg
)

pack_and_verify() {
  local variant="$1"
  local manifest="$2"
  local out_pkg="$3"
  shift 3
  local pack_args=(
    pack
    -manifest "${manifest}"
    -format tar
    -asset "bin/run.sh=${PLUGIN_DIR}/bin/run.sh"
    -asset "scripts/sync.sh=${PLUGIN_DIR}/scripts/sync.sh"
    -asset "README.md=${PLUGIN_DIR}/README.md"
    "$@"
    -out "${out_pkg}"
  )
  if [[ -n "${SIGN_KEY}" ]]; then
    pack_args+=(-key "${SIGN_KEY}")
  fi
  "${SCRATCH}/rpkg" "${pack_args[@]}" > "${SCRATCH}/packed-${variant}.json"

  local go_verify_args=(verify -in "${out_pkg}")
  local py_verify_args=("${VERIFY_PY}" --in "${out_pkg}")
  if [[ -n "${PUB_KEY}" ]]; then
    go_verify_args+=(-pub "${PUB_KEY}")
    py_verify_args+=(--pub "${PUB_KEY}")
  fi
  "${SCRATCH}/rpkg" "${go_verify_args[@]}" > "${SCRATCH}/go-verified-${variant}.json"
  cmp "${SCRATCH}/packed-${variant}.json" "${SCRATCH}/go-verified-${variant}.json"
  env -i HOME="${SCRATCH}" PATH='' "${PYTHON}" -I -B -S "${py_verify_args[@]}" > "${SCRATCH}/py-verified-${variant}.json"

  local size
  size="$(wc -c < "${out_pkg}" | tr -d ' ')"
  echo "Packed [${variant}] ${out_pkg} (${size} B) — Go & Python verified."
}

if [[ "${MODE}" == "standalone" || "${MODE}" == "all" ]]; then
  command -v xz >/dev/null 2>&1 || { echo "pack.sh: xz is required" >&2; exit 1; }
  (
    cd "${PLUGIN_DIR}"
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false \
      -ldflags="-s -w -buildid=" -o "${SCRATCH}/ddns" ./cmd/ddns
  )
  xz -T1 -9e --lzma2=dict=2MiB --check=crc32 -c "${SCRATCH}/ddns" > "${SCRATCH}/ddns.xz"
  OUT_STANDALONE="${OUT_ARG:-${PLUGIN_DIR}/ddns-${VERSION}-arm64.rpkg}"
  if [[ "${MODE}" == "all" ]]; then
    OUT_STANDALONE="${OUT_ARG}/ddns-${VERSION}-arm64.rpkg"
  fi
  pack_and_verify standalone "${PLUGIN_DIR}/manifest.json" "${OUT_STANDALONE}" \
    -asset "bin/ddns.xz=${SCRATCH}/ddns.xz"
  echo "  payload: raw=$(wc -c < "${SCRATCH}/ddns" | tr -d ' ') B, xz=$(wc -c < "${SCRATCH}/ddns.xz" | tr -d ' ') B"
fi

if [[ "${MODE}" == "shared" || "${MODE}" == "all" ]]; then
  OUT_SHARED="${OUT_ARG:-${PLUGIN_DIR}/ddns-${VERSION}-arm64-shared.rpkg}"
  if [[ "${MODE}" == "all" ]]; then
    OUT_SHARED="${OUT_ARG}/ddns-${VERSION}-arm64-shared.rpkg"
  fi
  pack_and_verify shared "${PLUGIN_DIR}/manifest.shared.json" "${OUT_SHARED}"
fi
