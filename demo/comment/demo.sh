#!/bin/sh
# Changes behaviour against pin.lock so the pull request comment shows each group:
# example.com is now fetched by curl instead of node (updated), api.github.com is
# new, and example.org is no longer fetched (removed).
set -eu
curl -fsS -o /dev/null https://example.com
curl -fsS -o /dev/null https://api.github.com
