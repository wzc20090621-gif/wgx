#!/usr/bin/env bash
set -euo pipefail

# Build WGX Windows Client & Server NSIS installers from staged binaries.
# Usage:
#   ./installer/build.sh [VERSION] [STAGING_DIR] [OUT_DIR]
# Example:
#   ./installer/build.sh 1.0.0 ./dist/staging ./dist

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

APP_VERSION="${1:-1.0.0}"
STAGING_DIR="${2:-${ROOT_DIR}/dist/staging}"
OUT_DIR="${3:-${ROOT_DIR}/dist}"

command -v makensis >/dev/null 2>&1 || {
  echo "error: makensis not found. Install NSIS first (e.g. apt-get install -y nsis)." >&2
  exit 1
}

for req in wgx-client.exe wgx-tray.exe wgx-server.exe wgx.ico; do
  if [[ ! -f "${STAGING_DIR}/${req}" ]]; then
    echo "error: missing ${STAGING_DIR}/${req}" >&2
    exit 1
  fi
done

mkdir -p "${OUT_DIR}"

CLIENT_OUT="${OUT_DIR}/WGX-Client-Setup-v${APP_VERSION}-amd64.exe"
SERVER_OUT="${OUT_DIR}/WGX-Server-Setup-v${APP_VERSION}-amd64.exe"

echo "==> Building WGX Client installer: ${CLIENT_OUT}"
makensis -V3 \
  "-DAPP_VERSION=${APP_VERSION}" \
  "-DDIST_DIR=${STAGING_DIR}" \
  "-DOUT_FILE=${CLIENT_OUT}" \
  "${SCRIPT_DIR}/wgx-client.nsi"

echo "==> Building WGX Server installer: ${SERVER_OUT}"
makensis -V3 \
  "-DAPP_VERSION=${APP_VERSION}" \
  "-DDIST_DIR=${STAGING_DIR}" \
  "-DOUT_FILE=${SERVER_OUT}" \
  "${SCRIPT_DIR}/wgx-server.nsi"

echo "==> Generating SHA256SUMS-installers.txt"
(
  cd "${OUT_DIR}"
  sha256sum \
    "WGX-Client-Setup-v${APP_VERSION}-amd64.exe" \
    "WGX-Server-Setup-v${APP_VERSION}-amd64.exe" \
    > SHA256SUMS-installers.txt
)

cat "${OUT_DIR}/SHA256SUMS-installers.txt"
