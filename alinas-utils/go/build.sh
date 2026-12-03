#!/bin/bash
set -e
cd "$(dirname "$0")"
CGO_ENABLED=0 go build -ldflags "-s -w" -o mount.alinas ./cmd/mount.alinas
echo "Done: go/mount.alinas"
