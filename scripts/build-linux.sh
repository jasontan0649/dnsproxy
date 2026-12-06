#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="${VERSION:-0.1.0-dev}"
COMMIT="$(git rev-parse --short HEAD 2>/dev/null || printf 'not-set')"
BUILD_TIME="$(date -u +'%Y-%m-%dT%H:%M:%SZ')"

mkdir -p dist/linux-amd64 dist/linux-arm64

for ARCH in amd64 arm64; do
  echo "Building Linux/${ARCH}..."
  GOOS=linux GOARCH="$ARCH" CGO_ENABLED=0 go build \
    -trimpath \
    -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildTime=${BUILD_TIME}" \
    -o "dist/linux-${ARCH}/dnsproxy" \
    ./cmd/dnsproxy
done
