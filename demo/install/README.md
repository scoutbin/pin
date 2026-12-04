# Install demo

Output of pin against a real `npm ci` of a project that depends on esbuild,
whose postinstall script checks its native binary. Every run used
`scripts/pin-docker.sh` (Linux engine, non-root, `node:22`) with a fresh home
directory.

| Step           | Command                                                                   | Exit | Files                                     |
| -------------- | ------------------------------------------------------------------------- | ---- | ----------------------------------------- |
| Record         | `pin record -- npm ci`                                                    | 0    | `pin.lock`, `record.txt`                  |
| Audit, clean   | `pin audit --report audit-clean.json -- npm ci`                           | 0    | `audit-clean.json`, `audit-clean.txt`     |
| Audit, drift   | `pin audit --report audit-drift.json -- npm ci` with the drift lock       | 0    | `audit-drift.json`, `audit-drift.txt`     |
| Enforce, clean | `pin enforce --report enforce-clean.json -- npm ci`                       | 0    | `enforce-clean.json`, `enforce-clean.txt` |
| Enforce, drift | `pin enforce --lock pin.lock.drift --report enforce-drift.json -- npm ci` | 77   | `enforce-drift.json`, `enforce-drift.txt` |

`pin.lock.drift` is `pin.lock` without the line that lets the esbuild
postinstall start its binary. It stands in for a dependency update that starts
doing something new. Audit reports the new behaviour as a finding and lets the
install finish. Enforce denies the exec, so the postinstall fails with `EPERM`
and pin exits 77 with the command that approves the finding.

To reproduce, copy `package.json` and `package-lock.json` to an empty
directory and run the commands there through `scripts/pin-docker.sh`.
