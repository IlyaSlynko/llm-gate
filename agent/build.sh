#!/usr/bin/env bash
# Build static Linux binaries into dist/ with SHA256SUMS:
#   ./build.sh 0.3.0                                          version stamp only
#   LLM_GATE_URL=https://llm-gate.example.com ./build.sh 0.3.0  also bake in your gate URL as the --gate default
set -euo pipefail
V=${1:?usage: ./build.sh X.Y.Z}
[[ $V =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version must be X.Y.Z" >&2; exit 2; }
cd "$(dirname "$0")"
PKG=llm-gate-agent
ldflags="-s -w -X main.version=$V"
[ -z "${LLM_GATE_URL:-}" ] || ldflags+=" -X main.defaultGate=$LLM_GATE_URL"

go vet ./...
go test -race -count=1 ./...
mkdir -p dist
rm -f dist/*
for a in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH=$a go build -trimpath -ldflags "$ldflags" -o "dist/$PKG-linux-$a" .
done
(cd dist && sha256sum "$PKG"-linux-* > SHA256SUMS)
[ "$(./dist/$PKG-linux-amd64 version 2>/dev/null || true)" = "$V" ] || [ "$(uname -m)" != x86_64 ] || { echo "version stamp missing" >&2; exit 1; }
cat dist/SHA256SUMS
