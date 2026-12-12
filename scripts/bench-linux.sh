#!/usr/bin/env bash
# Builds the engine tests for Linux and runs the engine benchmarks in the same
# Debian/node container and seccomp profile as test-linux.sh. Arguments are
# passed to the test binary as extra flags, e.g. -test.count=5.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
image="pin-engine-bench:$$"
trap 'rm -rf "$tmp"; docker rmi -f "$image" >/dev/null 2>&1 || true' EXIT

case "$(docker info --format '{{.Architecture}}')" in
  aarch64 | arm64) arch=arm64 ;;
  x86_64 | amd64) arch=amd64 ;;
  *) echo "unsupported docker architecture" >&2; exit 1 ;;
esac

cd "$root"
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -c -o "$tmp/engine.test" ./test/engine
cp scripts/test-linux.Dockerfile "$tmp/Dockerfile"
docker build -q --target base -t "$image" "$tmp" >/dev/null

docker run --rm --user 1000:1000 "$image" engine.test -test.run '^$' -test.bench . -test.benchmem "$@"
