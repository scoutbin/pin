---
name: pin
description: Audits what a command (such as npm ci) does on the system - network connects, file writes, sensitive reads, started programs - against a committed pin.lock, attributed to npm/pnpm packages. Use to record, audit, enforce or approve install, build and test behaviour.
license: Apache-2.0
compatibility: Requires the pin CLI (brew install scoutbin/tap/pin or npm install -g @scoutbin/pin). Full engine on Linux 5.14+; enforce needs Linux 6.7+. macOS is experimental and never complete.
---

pin flags go before the command: `pin <record|audit|enforce> [--lock pin.lock] [--report pin-report.json] <command...>`.

1. `pin record npm ci` writes `pin.lock`; commit it.
2. `pin audit --fail-on-findings --report pin-report.json npm ci` exits 78 on findings, 79 on incomplete coverage.
3. Review the report, then `pin approve pin-report.json --package <name>` (or `--finding <id>`, `--all`; sensitive findings need `--include-sensitive`).

`pin enforce` blocks anything outside the lock (exit 77). Exit 125 is a pin failure; follow the `run:` hint on stderr. Gate on exit codes and the report file, not terminal text.
