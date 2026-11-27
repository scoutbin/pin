#!/usr/bin/env bash
# Builds pin into bin/. Set GOOS and GOARCH to cross-compile; the binary is
# then named bin/pin-<os>-<arch>.
set -euo pipefail
cd "$(dirname "$0")/.."

goos="$(go env GOOS)"
goarch="$(go env GOARCH)"
out="bin/pin"
if [ "$goos/$goarch" != "$(go env GOHOSTOS)/$(go env GOHOSTARCH)" ]; then
  out="bin/pin-$goos-$goarch"
fi

CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build -trimpath -o "$out" .
echo "$out"
