# Changelog

## Unreleased

- feat: add `pin record`, `pin audit` and `pin enforce`, which wrap a command on Linux (amd64, arm64) and track its network connects, file writes, sensitive reads and process starts in `pin.lock`
- feat: add `pin approve` to add selected report findings to the lock without running anything
- feat: add `--lock`, `--report`, `--prune` and `--fail-on-findings`, and the exit codes 77, 78, 79, 125, 126 and 127
- feat: write a `pin-report/0` JSON report, a GitHub job summary and a single JSON object on stderr with `--json`
- feat: add an experimental macOS engine that observes process starts, file writes and sensitive reads, without network
- fix: keep `os.Root` opens from Go programs working under pin
- docs: document usage in Dockerfiles, GitHub Actions and for AI agents

## v0.0.1-alpha.2 - 2026-11-15

second alpha CLI release

- chore: bump spine for the direct npm binary bin

## v0.0.1-alpha.1 - 2026-11-14

first alpha CLI release
