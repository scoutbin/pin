# Changelog

## v0.0.1-alpha.4 - 2026-12-05

record the subcommand of started programs, lock version 2

- feat: record the subcommand of started programs

## v0.0.1-alpha.3 - 2026-12-05

third alpha with the record, audit, enforce and approve commands

- chore: point home and temp at the test dirs on windows
- fix: keep os.Root opens working under the open emulation
- feat: publish to chocolatey
- fix: use slash paths for lock roots and the re-run command
- chore: keep prettier off demos
- docs: add pin agent skill
- docs: add recorded install and runtime demos
- docs: document the experimental macos engine
- fix: create the home directory in the docker wrapper
- chore: define omitted device paths once
- chore: pass sensitive file targets to the engine
- chore: define event categories once
- chore: share signal forwarding between engines
- feat: add experimental macos engine
- docs: document cli, docker and github actions usage
- chore: add build, docker and end-to-end scripts
- feat: add record, audit, enforce and approve commands
- feat: add linux engine with seccomp and landlock
- feat: add lock format and event normalisation
- docs: specify pin behaviour, lock format and engine contract
- chore: bump spine and ignore build output
- chore: bump go to 1.27.4
- Use org-wide CONTRIBUTING and SECURITY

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
