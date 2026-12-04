# Runtime demo

pin wrapping a program instead of an install. `app.mjs` fetches a page, reads
`input.txt`, starts `uname` and writes `out/summary.txt`. `app-drift.mjs` is
the same app after a bad update. It also probes the cloud metadata endpoint
for credentials and appends a line to `~/.bashrc`.

Every run used `scripts/pin-docker.sh` (Linux engine, non-root, `node:22`) in a
fresh copy of this directory with a fresh home directory.

| Step           | Command                                                         | Exit | Files                                     |
| -------------- | --------------------------------------------------------------- | ---- | ----------------------------------------- |
| Record         | `pin record -- node app.mjs`                                    | 0    | `pin.lock`, `record.txt`                  |
| Audit, clean   | `pin audit --report audit-clean.json -- node app.mjs`           | 0    | `audit-clean.json`, `audit-clean.txt`     |
| Audit, drift   | `pin audit --report audit-drift.json -- node app-drift.mjs`     | 0    | `audit-drift.json`, `audit-drift.txt`     |
| Enforce, clean | `pin enforce --report enforce-clean.json -- node app.mjs`       | 0    | `enforce-clean.json`, `enforce-clean.txt` |
| Enforce, drift | `pin enforce --report enforce-drift.json -- node app-drift.mjs` | 77   | `enforce-drift.json`, `enforce-drift.txt` |

The lock holds three lines: the connect to `example.com:443`, the start of
`uname` and the writes under `./out/`. Reading `input.txt` is not recorded,
because pin only records reads of sensitive paths. Lines are `(unattributed)`
because no package install script is involved.

Both drift behaviours are sensitive targets, so the findings carry `!`. Audit
reports them and lets the app finish. Enforce denies both: the metadata fetch
fails and the app ignores it, the `~/.bashrc` write fails with `EPERM`, and pin
exits 77.
