#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"
# go.mod replace points at ../licensing for local development (remove on publish).
echo "[1/2] go vet"
GOTOOLCHAIN=go1.27.2 go vet ./...
echo "[2/2] go test"
GOTOOLCHAIN=go1.27.2 go test ./...
echo "All licensing-go tests passed using local ../licensing replace."
