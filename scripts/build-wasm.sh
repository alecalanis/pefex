#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
if [ "$(go env GOVERSION)" != go1.23.2 ]; then echo 'Expected Go 1.23.2 for byte-reproducible baseline; use a reviewed updated release for production.' >&2; exit 1; fi
GOOS=js GOARCH=wasm CGO_ENABLED=0 GOPROXY=off GOSUMDB=off go build -mod=vendor -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o vendor/xchacha.wasm ./src/wasm
