#!/usr/bin/env bash
# Offline verification: Go race tests, shell syntax, reproducible double-pack, and dual verification.
set -euo pipefail
umask 077

export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOTELEMETRY=off

PLUGIN_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${PLUGIN_DIR}/../.." && pwd)"
SCRATCH="$(mktemp -d)"
trap 'rm -rf -- "${SCRATCH}"' EXIT

echo "Checking shell syntax..."
for script in "${PLUGIN_DIR}/bin/run.sh" "${PLUGIN_DIR}"/scripts/*.sh; do
  sh -n "$script"
done
for script in "${PLUGIN_DIR}/pack.sh" "${PLUGIN_DIR}/verify.sh"; do
  bash -n "$script"
done

echo "[2/4] Running offline Go tests with -race..."
(
  cd "${PLUGIN_DIR}"
  test -z "$(gofmt -l .)"
  go vet ./...
  CGO_ENABLED=1 go test -race -count=1 ./...
)

echo "[3/4] Packing twice to verify deterministic reproducibility..."
PKG_A="${SCRATCH}/ddns-a.rpkg"
PKG_B="${SCRATCH}/ddns-b.rpkg"
bash "${PLUGIN_DIR}/pack.sh" "${PKG_A}"
bash "${PLUGIN_DIR}/pack.sh" "${PKG_B}"
cmp "${PKG_A}" "${PKG_B}"

echo "[4/4] Reproducible check passed."
PYTHON="$(command -v python3)"
"${PYTHON}" -I -B -S - "${PKG_A}" <<'PY'
import hashlib
from pathlib import Path
import sys

p = Path(sys.argv[1])
raw = p.read_bytes()
print(f"Verified deterministic ddns.rpkg: {len(raw)} bytes, SHA-256 {hashlib.sha256(raw).hexdigest()}")
PY
