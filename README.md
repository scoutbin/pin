# pin

pin wraps a command such as `npm ci` and records what it and its child processes do: network connects, file writes, reads of sensitive files and started programs. The record is a plain-text `pin.lock` that you commit. Later runs are checked against it, so a change in behaviour shows up in a pull request diff, attributed to the npm or pnpm package that caused it. It is built on [spine](https://github.com/scoutbin/spine).

What pin does:

- Records, audits and enforces the behaviour of one command and everything it spawns.
- Runs unprivileged. No root and no added capabilities.
- Never changes the lock in audit or enforce. The lock changes only through `pin record` and `pin approve`.

What pin does not do:

- It is not a security boundary. Privileged code, code that escapes the process tree and code that races pin's checks are out of scope.
- It checks behaviour, not content. It cannot tell that an allowed host serves different data or that an allowed file holds different contents.
- It does not record inbound connections, general file reads, payloads or command-line arguments. For a started program it records only the subcommand (`git:diff`), and only when the first argument has the shape of one.
- Behaviour never seen during `pin record` is not in the lock, so an incomplete lock causes false findings.

Wrapping commands run on Linux (amd64 and arm64) and, experimentally, on macOS. On other systems they exit 125. On Linux they need Linux 5.14 or newer and work without root. `pin enforce` also needs Landlock ABI 4, which means Linux 6.7 or newer.

On macOS, pin runs the command under `sandbox-exec` and reads the sandbox reports from the system log, without root. It observes process starts, file writes and deletes, and reads of sensitive files, but not network connects. macOS does not see arguments, so it records no subcommands. Every run on macOS is therefore `incomplete`: `pin record` writes no lock, `pin audit` does not compare network, and `pin enforce` exits 125. For the full engine on a Mac, use `scripts/pin-docker.sh` (see [Development](#development)).

[SPEC.md](SPEC.md) has the lock format and the full list of guarantees and non-guarantees.

## Quick start

```sh
pin record npm ci          # run the command, write pin.lock
git add pin.lock           # commit it and review it like code
pin audit npm ci           # report behaviour that is not in the lock
pin approve pin-report.json --all   # after an audit with --report pin-report.json
pin enforce npm ci         # block behaviour that is not in the lock
```

`pin record` merges into an existing lock and only adds entries. Re-recording unchanged behaviour gives a byte-identical file. Use one lock per command, for example `--lock pin.install.lock` and `--lock pin.test.lock`.

To approve findings, audit with a report, then select findings from it:

```sh
pin audit --report pin-report.json npm ci
pin approve pin-report.json --package esbuild
pin approve pin-report.json --finding <id> --include-sensitive
```

## Install

Pick one channel.

- install.sh (Linux and macOS, needs curl, or a wget that supports `--https-only`): `curl -fsSL https://raw.githubusercontent.com/scoutbin/pin/main/install.sh | sh`
- install.ps1 (Windows, PowerShell 5.1 or pwsh): run [install.ps1](install.ps1) from this repository.
- Homebrew: `brew install scoutbin/tap/pin`
- npm: `npm install -g @scoutbin/pin`
- GitHub Releases: archives `pin_<version>_<os>_<arch>.tar.gz` (`.zip` on Windows) for darwin, linux and windows on amd64 and arm64, with `checksums.txt`.

Run `pin version` to confirm the install.

The installers verify the archive's SHA-256 against `checksums.txt` before they install anything.

Installer variables:

| Variable                | Purpose                                                                                                          |
| ----------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `PIN_VERSION`           | Install this tag, such as `v0.0.1`. Takes precedence over `PIN_TRACK`.                                           |
| `PIN_TRACK`             | `stable` (default), `alpha`, `beta` or `rc`.                                                                     |
| `PIN_INSTALL_DIR`       | Install directory. Default `~/.local/bin` on install.sh, `%LOCALAPPDATA%\pin\bin` on install.ps1.                |
| `PIN_NO_MODIFY_PATH`    | Set to `1` to keep the installer from changing PATH.                                                             |
| `PIN_GITHUB_TOKEN`      | Token for the release lookup. Not sent with downloads.                                                           |
| `PIN_DOWNLOAD_BASE_URL` | install.sh only. Mirror for release assets. Requires `PIN_VERSION`, and must start with `https://` or `file://`. |

## Commands

```sh
pin record|audit|enforce [flags] [--] <command...>
pin approve <report> [flags]
```

| Command       | What it does                                                                                                                                                                        |
| ------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `pin record`  | Runs the command and merges its behaviour into the lock. Add-only.                                                                                                                  |
| `pin audit`   | Runs the command and reports behaviour that is not in the lock. Never blocks.                                                                                                       |
| `pin enforce` | Runs the command and blocks behaviour that is not in the lock.                                                                                                                      |
| `pin approve` | Adds selected findings from a report to the lock. Runs nothing.                                                                                                                     |
| `pin version` | Version, commit, build time, OS and architecture.                                                                                                                                   |
| `pin info`    | Executable path, install channel and version.                                                                                                                                       |
| `pin check`   | Compares the build with the newest release on its track. Reads `GITHUB_TOKEN`.                                                                                                      |
| `pin upgrade` | Linux and macOS. Replaces an install.sh install in place, accepts `--version <tag>`. For npm and Homebrew installs it prints the command to run. On Windows, run install.ps1 again. |

pin flags go before the command. The first word that is not a flag starts the command, and every later word is passed to it unchanged, including `-h` and `--`. `pin audit curl -h` runs `curl -h`. `--` before the command is optional. pin cannot attach to a running process.

Flags:

| Flag                  | Applies to                      | Meaning                                                                                           |
| --------------------- | ------------------------------- | ------------------------------------------------------------------------------------------------- |
| `--lock <path>`       | record, audit, enforce, approve | Lock file. Default `pin.lock`. Its directory is the workspace, and lock paths are relative to it. |
| `--report <file>`     | record, audit, enforce          | Write the JSON report to this file.                                                               |
| `--prune`             | record                          | Remove entries of packages that are no longer installed. Nothing else is ever removed.            |
| `--fail-on-findings`  | audit                           | Exit 78 on findings and 79 on an incomplete run.                                                  |
| `--comment <file>`    | audit                           | Write the behaviour changes as a Markdown pull request comment body to this file.                 |
| `--all`               | approve                         | Select every finding.                                                                             |
| `--package <names>`   | approve                         | Select the findings of these packages, comma-separated.                                           |
| `--finding <ids>`     | approve                         | Select these finding ids, comma-separated.                                                        |
| `--include-sensitive` | approve                         | Allow sensitive findings to be added.                                                             |

Global flags: `--json`, `--no-color` (also set by `NO_COLOR`), `--version`, `-h` and `--help`.

pin writes nothing to stdout while it wraps a command. Its own output goes to stderr.

Behaviour to know:

- `audit` and `enforce` exit 125 before launching when the lock is missing or invalid, and name `pin record` as the next command.
- `enforce` also exits 125 before launching when the lock does not list all of network, process and file in its `observed` header.
- `record` writes nothing when the command fails, the run is interrupted, events are lost, a category is not observed or leftover processes had to be killed. pin says the lock was not written and exits 79.
- `record` reports entries of packages that are no longer installed as stale. `--prune` removes them.
- `approve` with no selection on a terminal lists each finding and asks. With no terminal, or with `--json`, it lists the findings, adds nothing and exits 2.
- `approve` skips findings the lock already covers.
- Sensitive entries are marked with a leading `! ` in the lock. `approve` adds them only with `--include-sensitive`.

### Outcomes and exit codes

A run has one outcome: `clean`, `findings` (audit), `blocked` (enforce), `incomplete` (coverage was not full) or `error`.

| Code               | Meaning                                                                                                                          |
| ------------------ | -------------------------------------------------------------------------------------------------------------------------------- |
| command's own code | The command ran and no code below applies. A command killed by signal N exits `128+N`.                                           |
| `0`                | `pin approve` succeeded. `pin version`, `info`, `check` and `upgrade` succeeded.                                                 |
| `1`                | `pin check` found a newer release.                                                                                               |
| `2`                | Usage error, or `approve` could not proceed: no selection, unknown id or package, or a rejected report.                          |
| `77`               | `enforce` blocked at least one action.                                                                                           |
| `78`               | `audit --fail-on-findings` found behaviour outside the lock.                                                                     |
| `79`               | `audit --fail-on-findings` ran with incomplete coverage, or `record` wrote no lock.                                              |
| `125`              | pin failed: unsupported platform, missing or invalid lock, Landlock unavailable for `enforce`, or a lock or report write failed. |
| `126` / `127`      | The command is not executable / was not found.                                                                                   |

Gate on the exit code. A wrapped command can forge terminal output, the job summary and the report file, but not pin's exit code.

## Dockerfile

Install pin in the image and prefix the step you want to watch. Copy `pin.lock` in with the sources.

```dockerfile
RUN curl -fsSL https://raw.githubusercontent.com/scoutbin/pin/main/install.sh | PIN_INSTALL_DIR=/usr/local/bin PIN_NO_MODIFY_PATH=1 sh
COPY package.json package-lock.json pin.lock ./
RUN pin audit --fail-on-findings npm ci
```

pin needs no root and no added capabilities, so the step works in `docker build` and under Docker's default seccomp profile. To write a lock from a container, run `pin record` with the project directory mounted and commit the result.

## GitHub Actions

There is no separate run action. The install action puts pin on PATH, and you run pin as a step.

```yaml
- uses: scoutbin/pin@v0.0.1
  with:
    version: v0.0.1
- run: pin audit --fail-on-findings --report pin-report.json npm ci
- uses: actions/upload-artifact@v4
  if: always()
  with:
    name: pin-report
    path: pin-report.json
```

- When `GITHUB_STEP_SUMMARY` is set, pin appends a markdown summary to it, sensitive findings first.
- Start with `audit`. Switch to `enforce` once the lock is stable.
- To approve new behaviour without running untrusted code locally, download the report artifact, run `pin approve` on it and commit the lock. Reviewers read the lock diff.
- pin never commits or pushes.

The ref after `@` selects the action code, not the installed version. If you leave out `version`, the action installs the newest release on `track`, whatever the ref is. You can use a full commit SHA as the ref instead of the tag.

Inputs:

- `version`: release tag. Overrides `track`.
- `track`: default `stable`.
- `install-dir`: default `$RUNNER_TEMP/pin/bin`.
- `token`: default `github.token`. Used for the release lookup only.

Outputs: `version` and `path`.

## Pull request comment

One step installs pin, runs your command under `pin audit` and posts the behaviour changes as a single comment on the pull request. The comment is updated in place on every push.

```yaml
on: pull_request
permissions: { contents: read, pull-requests: write }
jobs:
  pin:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<sha>
        with: { persist-credentials: false }
      - uses: scoutbin/pin/comment@<sha>
        with:
          run: npm ci
```

Inputs:

| Input               | Default               | Meaning                                                                                                                                                                                                                                                                |
| ------------------- | --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `run`               | required              | Command line to audit. It is split into words with shell quoting and expansion rules, but pin runs the command directly, so pipes, redirects and operators like && do not apply. Treat it like a run step and never put event data such as a pull request title in it. |
| `working-directory` | `.`                   | Directory the command runs in.                                                                                                                                                                                                                                         |
| `lock`              | `pin.lock`            | Lock file, relative to `working-directory`.                                                                                                                                                                                                                            |
| `fail-on-findings`  | `false`               | Fail the job on findings or an incomplete run.                                                                                                                                                                                                                         |
| `version`           | newest on `track`     | Release tag to install. Overrides `track`.                                                                                                                                                                                                                             |
| `track`             | `stable`              | `stable`, `alpha`, `beta` or `rc`.                                                                                                                                                                                                                                     |
| `token`             | `github.token`        | Posts the comment and looks up the release. The audited command never sees it.                                                                                                                                                                                         |
| `author`            | `github-actions[bot]` | Login whose comment is updated. Set it when another token posts.                                                                                                                                                                                                       |

Outputs: `comment-id`, `action` (`created`, `updated`, `unchanged` or `skipped`), `exit-code` and `report`, the path of the JSON report. Upload the report as an artifact to approve findings later with `pin approve`.

What the comment lists:

- New: behaviour that is not in `pin.lock`.
- Updated: the same action and target, now attributed to a different package, phase or chain.
- Removed: a lock entry that a complete run did not see. A cache that skipped the step can cause this too.

Behaviour:

- Linux runners and the `pull_request` event only. `pull_request_target` is rejected because it gives a write token to a workflow that handles untrusted code.
- On pull requests from forks the token is read-only, so no comment is posted and `action` is `skipped`. pin still adds its summary to the job.
- The comment is posted before the job fails. With `fail-on-findings` the job ends non-zero after the comment is up, and it also ends non-zero when the audited command fails.

## AI agents and automation

- Gate on the exit code and read the report file. Do not parse terminal text.
- `--json` makes pin write exactly one JSON object to stderr when a wrapping command ends. stdout is untouched, so the wrapped command's stdout stays clean. `pin approve --json` writes its single result object (`pin-approve/0`) to stdout instead.
- The report schema is `pin-report/0` and is experimental. It holds `mode`, `lock`, `outcome`, `reasons`, `exit_code`, `findings` and, when relevant, `next`, `added`, `stale`, `notes`, `removed` and `updated`. Each finding has `id`, `line`, `category`, `sensitive`, `package`, `phase`, `chain` and `approve`, a ready `pin approve` command for that finding. Findings list sensitive ones first. An audit lists in `removed` the lock lines its run did not see, and in `updated` the findings (`id`, `was`) that replace a lock line with the same action and target; it leaves both out when the run's coverage cannot be trusted.
- Every error ends with a `run:` line holding the next command to run, also in the report as `next`.
- `pin approve` never runs anything. It treats the report as untrusted input, rejects it on any invalid finding, recomputes sensitivity itself and writes only to the lock named by `--lock`. Sensitive findings need `--include-sensitive`, even with `--all`.

## Feedback

Report bugs and request features in [GitHub Issues](https://github.com/scoutbin/pin/issues). See [CONTRIBUTING.md](https://github.com/scoutbin/.github/blob/main/CONTRIBUTING.md) for what to include and for why pull requests are not accepted. Report security vulnerabilities as described in [SECURITY.md](https://github.com/scoutbin/.github/blob/main/SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).

## Development

`scripts/build.sh` builds `bin/pin` for the current system. Set `GOOS` and `GOARCH` to cross-compile, for example `GOOS=linux scripts/build.sh` gives `bin/pin-linux-<arch>`. To run the full Linux engine from another host, such as macOS, `scripts/pin-docker.sh` runs pin from the checkout in a Linux container with the current directory mounted, for example `scripts/pin-docker.sh audit -- npm ci`. `scripts/test-linux.sh` runs the engine tests in Docker, unprivileged, with both `docker run` and `docker build`. `scripts/test-e2e.sh` runs record, audit, approve and enforce against a real `npm ci` of `test/e2e/fixture` in a Docker container and needs internet access.
