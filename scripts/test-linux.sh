#!/usr/bin/env bash
# Builds the engine tests for Linux and runs them in a Debian/node container
# under Docker's default seccomp profile, once with docker run and once as a
# docker build step.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

case "$(docker info --format '{{.Architecture}}')" in
  aarch64 | arm64) arch=arm64 ;;
  x86_64 | amd64) arch=amd64 ;;
  *) echo "unsupported docker architecture" >&2; exit 1 ;;
esac

cd "$root"
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -c -o "$tmp/engine.test" ./test/engine
cp scripts/test-linux.Dockerfile "$tmp/Dockerfile"

image="pin-engine-test:$$"
docker build -q --target base -t "$image" "$tmp" >/dev/null
trap 'rm -rf "$tmp"; docker rmi -f "$image" >/dev/null 2>&1 || true' EXIT

echo "== docker run =="
docker run --rm --user 1000:1000 -e PIN_TEST_NETWORK "$image" engine.test -test.v

echo "== docker build =="
docker build --no-cache --progress=plain --target build-step --build-arg CACHE_BUST="$(date +%s)" --build-arg PIN_TEST_NETWORK="${PIN_TEST_NETWORK:-}" "$tmp"
