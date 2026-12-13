# Changelog

## v0.0.1-alpha.5 - 2026-12-13

comment behaviour changes on pull requests

- chore: format readme
- feat: comment behaviour changes on pull requests
- fix: compare the missing report error with the platform's message
- fix: exit 79 when record writes no lock
- fix: say pin's flags go before the command and that macOS is supported
- fix: name the cause when the report cannot be read
- fix: treat an unresolvable directory as a lost event instead of keeping the raw path
- fix: touch the start marker at once when attaching
- fix: sync the temp file before renaming it into place
- fix: report a log stream read error instead of a missing end marker
- fix: parse sandbox reports by pid and operation and flag ambiguous ones
- fix: kill the command when the supervisor loop fails
- fix: keep the unknown parent test from racing the middle subshell
- chore: skip the pid alias table for paths outside proc and dev
- chore: read exec pointers and strings a page at a time
- chore: resolve directory symlinks with openat2 instead of lstat per component
- chore: read task and stat from proc with raw reads
- chore: compile and encode each lock entry once while parsing
- chore: skip glob intersection on a first segment literal mismatch
- chore: add benchmarks for the lock layer and the engine
- fix: skip the lock mode test on windows
- fix: bump spine for the shared zizmor config
- chore: bump spine and run tests with the race detector
- fix: accept run markers only from helper processes and keep lock file mode
- chore: run ci through shared spine workflows with a ci-ok gate
- fix: bump go to 1.27.5 and spine
- chore: simplify with stdlib helpers and drop dead code
- fix: keep signals off the thread that injects a descriptor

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
