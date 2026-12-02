#!/usr/bin/env bash
# Runs pin from this checkout in a Linux container, for hosts that cannot run
# the engine natively. The current directory is mounted at the same path, so
# the lock and report land where they would on Linux. Set PIN_DOCKER_IMAGE to
# change the image.
#
#   cd my-project && /path/to/pin/scripts/pin-docker.sh audit -- npm ci
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"

case "$(docker info --format '{{.Architecture}}')" in
  aarch64 | arm64) arch=arm64 ;;
  x86_64 | amd64) arch=amd64 ;;
  *) echo "unsupported docker architecture" >&2; exit 125 ;;
esac
bin="$(GOOS=linux GOARCH="$arch" "$root/scripts/build.sh")"

tty=()
if [ -t 0 ] && [ -t 1 ]; then
  tty=(-t)
fi

exec docker run --rm -i ${tty[@]+"${tty[@]}"} \
  --user "$(id -u):$(id -g)" \
  -e HOME=/tmp/home -e NO_COLOR -e GITHUB_STEP_SUMMARY \
  -v "$root/$bin:/usr/local/bin/pin:ro" \
  -v "$PWD:$PWD" -w "$PWD" \
  "${PIN_DOCKER_IMAGE:-node:22}" sh -c 'mkdir -p "$HOME" && exec pin "$@"' pin "$@"
