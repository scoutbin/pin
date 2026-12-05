#!/usr/bin/env bash
# End-to-end check of pin against a real `npm ci` on Linux. Builds pin for the
# Docker architecture and runs this script again inside node:22 as a non-root
# user, on scratch copies of test/e2e/fixture. Needs internet access.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"

if [ "${PIN_E2E_INSIDE:-}" != 1 ]; then
  case "$(docker info --format '{{.Architecture}}')" in
    aarch64 | arm64) arch=arm64 ;;
    x86_64 | amd64) arch=amd64 ;;
    *) echo "unsupported docker architecture" >&2; exit 1 ;;
  esac
  bin="$(GOOS=linux GOARCH="$arch" "$root/scripts/build.sh")"
  exec docker run --rm --user 1000:1000 -e PIN_E2E_INSIDE=1 -e NO_COLOR=1 \
    -v "$root/$bin:/usr/local/bin/pin:ro" \
    -v "$root/test/e2e/fixture:/fixture:ro" \
    -v "$root/scripts/test-e2e.sh:/e2e.sh:ro" \
    node:22 bash /e2e.sh
fi

scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
runs=0

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# Each run gets a fresh project copy and a fresh HOME so the npm cache never
# changes what is observed.
fresh() {
  runs=$((runs + 1))
  dir="$scratch/run$runs"
  mkdir -p "$dir" "$dir/home"
  cp /fixture/package.json /fixture/package-lock.json "$dir"
  [ $# -eq 0 ] || cp "$1" "$dir/pin.lock"
  cd "$dir"
  export HOME="$dir/home"
}

# run_pin EXPECTED_EXIT ARGS... runs pin in the current project.
run_pin() {
  local want="$1" rc=0
  shift
  pin "$@" >out.log 2>&1 || rc=$?
  [ "$rc" -eq "$want" ] || { cat out.log >&2; fail "pin $1: exit $rc, want $want"; }
}

report() { node -e 'const r=JSON.parse(require("fs").readFileSync(process.argv[1]));console.log(eval(process.argv[2]))' "$1" "$2"; }

seconds() {
  local start end
  start=$(date +%s.%N)
  "$@" >/dev/null 2>&1
  end=$(date +%s.%N)
  node -p "($end - $start).toFixed(2)"
}

median() { printf '%s\n' "$@" | sort -n | sed -n 2p; }

echo "== record"
fresh
run_pin 0 record -- npm ci
lock1="$scratch/lock1"
cp pin.lock "$lock1"
head -n 1 pin.lock | grep -qx 'pin-lock 2 observed=network,process,file' || fail "unexpected lock header"
grep -q '^esbuild postinstall ' pin.lock || fail "no esbuild postinstall lines"
cat pin.lock

echo "== determinism"
fresh "$lock1"
run_pin 0 record -- npm ci
cmp pin.lock "$lock1" || { diff "$lock1" pin.lock >&2; fail "re-record changed the lock"; }

echo "== audit clean"
fresh "$lock1"
run_pin 0 audit --fail-on-findings --report r.json -- npm ci
[ "$(report r.json r.outcome)" = clean ] || fail "outcome is not clean"

echo "== audit finding and approve"
removed="$(grep -m1 '^esbuild postinstall write ' "$lock1")"
[ -n "$removed" ] || fail "no attributed write line to remove"
fresh
grep -vxF "$removed" "$lock1" >pin.lock
run_pin 78 audit --fail-on-findings --report r.json -- npm ci
[ "$(report r.json r.findings.length)" = 1 ] || fail "want exactly one finding"
[ "$(report r.json 'r.findings[0].line')" = "$removed" ] || fail "finding is not the removed line"
run_pin 0 approve r.json --all
cmp pin.lock "$lock1" || fail "approve did not restore the lock"
run_pin 0 audit --fail-on-findings --report r.json -- npm ci
[ "$(report r.json r.outcome)" = clean ] || fail "outcome is not clean after approve"

echo "== enforce"
kernel="$(uname -r | cut -d. -f1,2)"
if [ "$(printf '%s\n6.7\n' "$kernel" | sort -V | head -n 1)" != 6.7 ]; then
  echo "SKIP: enforce needs Landlock ABI 4 (Linux 6.7), kernel is $(uname -r)"
else
  fresh "$lock1"
  run_pin 0 enforce -- npm ci
  fresh
  grep -v '^(unattributed) - connect ' "$lock1" >pin.lock
  run_pin 77 enforce -- npm ci
fi

echo "== overhead (median of 3, seconds)"
plain=() audited=()
for _ in 1 2 3; do
  fresh "$lock1"
  plain+=("$(seconds npm ci)")
  fresh "$lock1"
  audited+=("$(seconds pin audit -- npm ci)")
done
echo "npm ci:           $(median "${plain[@]}")"
echo "pin audit npm ci: $(median "${audited[@]}")"

echo "PASS"
