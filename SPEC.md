# pin - product spec

Status: `draft`

## 1. Purpose and users

pin is a committed lockfile for what a command does: its network, file and process behaviour, attributed to the package that caused it, and reviewed as a diff in the pull request.

**Problem:** Builds, installs and scripts run code you did not write. A dependency update can start calling a new host, reading credentials, or spawning `curl` from a shell, and nobody notices until after the damage. pin makes that behaviour explicit and reviewable, the way a dependency lockfile does for versions.

**User:** a maintainer or platform engineer responsible for a repository's dependencies, with CI on GitHub Actions and often a Docker build. Security-minded, but not a security team.

**Job:** "When a dependency change alters what my install, build or test does, show me in the pull request, attributed to the package, so I can accept or reject it in the same review as the version bump."

**Secondary job:** "Once the behaviour is known, stop anything outside it from running in CI."

Positioning: lead with "behaviour diff in your pull request". pin is not a sandbox and is not pitched as one.

| Alternative                                 | Where pin wins                                                                            | Where pin loses                                                                       |
| ------------------------------------------- | ----------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| StepSecurity Harden-Runner                  | Baseline lives in the repo and is reviewed in the PR. Works locally, in Docker and in CI. | No lock maintenance, mature, full coverage on GitHub-hosted Linux.                    |
| Egret                                       | Committed baseline as the core product. Package attribution.                              | Exists today on Linux.                                                                |
| npm/pnpm/Bun script allowlists              | Records what an allowed script does and flags when that changes in a later version.       | For projects that allow no scripts, the allowlist removes most install risk for free. |
| Socket sfw, Aikido Safe Chain, Datadog scfw | Catches unknown or new behaviour, not only known-bad packages.                            | They act before code runs.                                                            |
| nono, Anthropic srt                         | Diffs against a recorded baseline, covers CI and Docker.                                  | Stronger containment.                                                                 |

## 2. Core concepts

- **Pinned process:** the command pin launches, plus everything it spawns (its whole process tree).
- **pin.lock:** a text file in the repo holding the approved behaviour of the pinned process. It is committed and reviewed like code.
- **Workspace:** the directory containing the lock file. Paths in the lock are relative to it.
- **Event categories:** network, file, process (section 4).
- **Modes:**
  - **Record:** observe and write behaviour into the lock.
  - **Audit:** observe, compare against the lock, report findings, never block.
  - **Enforce:** observe, compare against the lock, block anything not in it.
- **Finding / violation:** an event not covered by the lock. In audit it is a reported finding. In enforce it is a blocked action. Both name the category, the target, the package, the phase and the program chain.
- **Outcome:** the result of a run (section 3).
- **The lock changes only through explicit approval commands: `pin record` and `pin approve`.** Audit and enforce never write the lock. The GitHub Actions workflow never commits. The lock diff review is the control.

## 3. CLI

```
pin record|audit|enforce [pin flags] [--] <command...>
pin approve <report> [--all | --package <name>[,<name>...] | --finding <id>[,<id>...]] [--include-sensitive] [--lock <path>]
```

| Command       | What it does                                                               |
| ------------- | -------------------------------------------------------------------------- |
| `pin record`  | Launches the command, watches it, merges its behaviour into the lock.      |
| `pin audit`   | Launches the command, watches it, reports findings. Never blocks.          |
| `pin enforce` | Launches the command, watches it, blocks anything not in the lock.         |
| `pin approve` | Adds selected findings from a report to the lock without running anything. |

Parsing:

- pin flags go before the command. The first non-flag token starts the command and every later token is passed to it verbatim, including `-h` and `--`. A `--` before the command is optional.
- `pin audit curl -h` runs `curl -h`. `pin audit --report r.json npm run test -- --watch` passes `run test -- --watch` to npm.
- Attaching to an already running process is not supported.

Flags:

| Flag                                                                 | Applies to             | Meaning                                                                                             |
| -------------------------------------------------------------------- | ---------------------- | --------------------------------------------------------------------------------------------------- |
| `--lock <path>`                                                      | all                    | Lock file. Default `pin.lock` in the current directory. The workspace is the lock file's directory. |
| `--report <file>`                                                    | record, audit, enforce | Write the JSON report (schema `pin-report/0`, experimental).                                        |
| `--fail-on-findings`                                                 | audit                  | Exit `78` on findings and `79` on an incomplete run.                                                |
| `--comment <file>`                                                   | audit                  | Write the behaviour changes as a Markdown pull request comment body to this file.                   |
| `--prune`                                                            | record                 | Remove entries of packages that are no longer installed.                                            |
| `--all`, `--package <name>`, `--finding <id>`, `--include-sensitive` | approve                | Selection (below).                                                                                  |

Use one lock per command, for example `pin.install.lock` and `pin.test.lock`.

Output:

- pin never writes to stdout while wrapping a command. Its own output goes to stderr.
- spine's global `--json` makes pin's stderr output a single JSON report object. `NO_COLOR` is respected.
- `pin approve --json` writes its result object (`pin-approve/0`) to stdout, because approve wraps no command.
- Every error message ends with the exact next command to run.

Behaviour:

- Audit and enforce fail with `125` before launching if the lock is missing or invalid, and name `pin record` as the next command.
- Record merges, add-only. It keeps hand-edited entries and patterns. Entries of packages no longer installed are reported as stale. `--prune` removes only those entries. Nothing else is ever removed.
- Record writes nothing if any category was not observed, the run was interrupted, or the command failed. pin then says the lock was not written and exits `79`.
- Record reads the lock once before launching and writes from that copy after the command exits, through a temp file and rename. A lock that does not parse stops record before launch.
- `pin approve` adds findings from a report:
  - Selection is `--all`, `--package <name>,...` or `--finding <id>,...` (comma-separated).
  - With no selection on a TTY, approve lists each finding and adds the confirmed ones.
  - With no selection and no TTY, approve exits `2` and lists the findings with their ids.
  - Sensitive findings need `--include-sensitive`, even with `--all`.
  - Safety rules are in section 11.

### Outcomes

| Outcome      | Meaning                                                                                                           |
| ------------ | ----------------------------------------------------------------------------------------------------------------- |
| `clean`      | Every category the mode needs had full coverage, no events were lost, the run was not interrupted, nothing found. |
| `findings`   | Audit found events not in the lock.                                                                               |
| `blocked`    | Enforce blocked at least one action.                                                                              |
| `incomplete` | Coverage was not full. Reasons: lost events, interrupted, category not observed, leftover processes killed.       |
| `error`      | pin failed (exit `125`).                                                                                          |

### Exit codes

| Code               | Meaning                                                                                                                                      |
| ------------------ | -------------------------------------------------------------------------------------------------------------------------------------------- |
| command's own code | The command ran and no code below applies. A command killed by signal N exits `128+N`.                                                       |
| `2`                | Usage error. The command did not run.                                                                                                        |
| `77`               | Enforce blocked at least one action.                                                                                                         |
| `78`               | Audit found findings and `--fail-on-findings` is set.                                                                                        |
| `79`               | Outcome is `incomplete` and `--fail-on-findings` is set, or record wrote no lock.                                                            |
| `125`              | pin failed: cannot observe, invalid lock, missing lock, Landlock unavailable for enforce, report or lock write failed, unsupported platform. |
| `126` / `127`      | The command could not be executed / was not found.                                                                                           |

Precedence: `2` > `125` > `126`/`127` > `77` > `78` > `79` > command's code. The built-in spine commands (`version`, `info`, `check`, `upgrade`) keep their own codes.

The exit code is the only channel the child process cannot forge. Terminal output, job summary and report file can all be forged by it. Gate on the exit code.

### Report and agentic use

The report file (`--report`) is JSON. Per finding:

| Field       | Content                                         |
| ----------- | ----------------------------------------------- |
| `id`        | Stable hash of the would-be lock line.          |
| `line`      | The lock line pin would add.                    |
| `category`  | `network`, `file` or `process`.                 |
| `sensitive` | Computed by pin.                                |
| `package`   | Package name, or `null` when unattributed.      |
| `phase`     | Lifecycle event, or `null`.                     |
| `chain`     | Array of programs.                              |
| `approve`   | A ready `pin approve` command for this finding. |

The report also holds `outcome`, `reasons` and the exit code. An audit adds `removed`, the lock lines its run did not see in a category the lock observes, and `updated`, pairs of a finding `id` and the lock line `was` it replaces (same action, target and destination, other package, phase or chain). Neither is set when the run's coverage cannot be trusted. An updated finding stays a finding. Findings are sorted sensitive first, then by lock key. Docs state that agents gate on the exit code and read the report file, and never parse terminal text.

## 4. What pin.lock captures

General rules:

- Plain text, one entry per line, sorted, deterministic. The same behaviour always yields the same file.
- No versions, timestamps, PIDs, run IDs, machine names or command-line arguments. The one exception is the subcommand of a started program (section 11).
- Every entry names the package that caused it, or `(unattributed)`, plus the program chain from that package's script to the action.
- Entries are sorted by package first, so a bump of one package yields one contiguous block in the diff. A bump with unchanged behaviour yields no lock diff.
- The diff is readable in the GitHub PR view without tooling.
- Entries can be hand-edited and can use rooted patterns to approve legitimately variable behaviour.

| Category | v1 captures                                                                          | Notes                                                                                                                |
| -------- | ------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------- |
| Network  | TCP connects and UDP sends: destination hostname (or IP) and port                    | Hostname, not IP, where pin read the DNS reply (section 7). Payload and volume are not recorded.                     |
| File     | Write/create, move/rename, delete. Reads of sensitive paths only (section 5).        | Paths only, never contents. General reads are later.                                                                 |
| Process  | Each program started, with its subcommand, and the chain of programs that started it | Arguments are excluded because they carry secrets and change between runs. Only the subcommand is kept (section 11). |

Inbound network and general file reads are later. They are the noisiest and least useful for supply-chain guarding.

**Attribution:** package attribution is required for npm and pnpm. It is reliable for lifecycle scripts (such as `postinstall`), because pin decides it at the script's root process from data the package manager sets, and descendants inherit it. Behaviour that runs inside an already running process, such as a library calling the network from inside `node` during tests, is attributed to that process's package and phase, or `(unattributed)`. pin never guesses. Rules are in section 11.

**Noise handling:**

- The workspace, the home directory and the temp directory are rooted placeholders, so the lock is identical across machines and checkouts.
- Temporary and cache locations, and the top-level command's workspace writes, collapse to pattern entries (section 11).
- Repeated identical events are stored once.
- Defaults are built into pin and versioned with it. A change is stated in the release notes because it can change locks.
- Of a program's arguments only the subcommand is recorded, chosen by a shape rule that keeps values, paths and secrets out (section 11). The macOS engine does not see arguments and records no subcommand.

## 5. Sensitive targets

pin tags targets that matter for supply-chain attacks, from a built-in list that is documented and versioned with pin:

- Credential and config files: `~/.ssh/**`, `~/.aws/**`, `~/.npmrc`, `~/.pypirc`, `~/.docker/config.json`, `~/.kube/config`, `~/.gitconfig`, `~/.git-credentials`, `.env*` in the workspace, cloud CLI config directories.
- Cloud metadata endpoints: `169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`.
- Persistence targets: shell rc files, `.git/hooks/**`, CI config files in the workspace.
- Network tools started by a package: `curl`, `wget`, `nc`.
- Broad patterns: a pattern whose literal prefix is only a root (`./**`, `~/**`, `/**`), a bare `*` host, or a `*` port. They can widen what is allowed without showing up as a new target.

Sensitivity is computed by pin and shown in the lock as a leading `! `, so it is visible in the diff. A pattern is sensitive when it intersects a sensitive target (`write ~/**` is sensitive, `write ~/.npm/_cacache/**` is not). pin rejects a lock where a sensitive entry lacks the marking, so hand-editing cannot hide it. A `!` on an entry pin does not consider sensitive is accepted and dropped on the next write. A pin release that extends the list can make existing locks invalid until the marking is added, and the release notes say so. Tagged findings come first in the terminal, the summary and the report.

## 6. Enforcement guarantees and non-guarantees

**Guarantees:**

- Every outbound network connect, file write and process start of the pinned process tree is checked against the lock, and every read-only open is checked for sensitive paths.
- A disallowed action fails for the process with `EPERM`, and pin reports it.
- File writes and TCP connects outside the lock's write hierarchies and ports are bounded by Landlock, which the process cannot race (section 7).
- If the supervisor dies, trapped syscalls fail (fail closed).
- Enforce never modifies the lock and makes no network calls of its own.
- Unchanged command plus unchanged dependencies produce no findings. A run that flaps because of noise handling is a pin bug.

**Non-guarantees (stated in the docs):**

- pin is not a security boundary. Privileged code, code that escapes the process tree (for example by asking an already running daemon to act for it), and code that races pin's checks are out of scope.
- Record and audit do not observe UDP data sent with `write` or `writev` on a connected socket (section 7).
- Execve, rename and unlink checks read paths from process memory and are racy. Opens and, with socket emulation, connects are not (section 7).
- pin checks behaviour, not content. It cannot tell that an allowed host serves different data or an allowed file holds different contents.
- Behaviour never seen during record is not in the lock. An incomplete lock causes false findings, not silent gaps.
- Attribution inside a single process is per process, not per JavaScript module.
- pin cannot protect a machine where the attacker already controls pin or the lock.

## 7. Platforms and engine contract

v1 supports Linux on amd64 and arm64 only. On other operating systems and architectures the wrapping commands exit `125` with "unsupported platform". The built-in spine commands work everywhere.

Requirements:

- No root and no added capabilities. pin works on GitHub-hosted `ubuntu` runners, under `docker run` (default seccomp profile, non-root user) and inside `docker build`.
- Kernel 5.14 or newer, for file descriptor injection with the send flag.
- Landlock ABI 4 or newer for TCP port rules. Needed by enforce only. Enforce refuses to launch (`125`) when Landlock is unavailable.
- pin never silently degrades. If a category cannot be observed, pin names the gap before the command starts and the outcome is `incomplete`.

### Engine contract

pin re-executes itself as a shim that:

1. sets `no_new_privs`;
2. applies Landlock (enforce only);
3. installs a seccomp user-notification filter, inherited by the whole tree and impossible to remove;
4. hands the listener to the supervisor from an unfiltered thread;
5. execs the command.

The supervisor must:

- Deny syscalls of non-native architectures and `io_uring_setup`.
- Perform file opens on the process's behalf and inject the descriptor, so the checked path is the opened path. Read-only opens are trapped too, because sensitive reads need them.
- Create sockets on the process's behalf, so pin holds a copy. pin then performs `connect` itself with its own copy of the address (race-free) and reads DNS replies exactly. If socket emulation is unavailable, connect is observed but racy, and the report says so.
- Check execve, rename and unlink on a best-effort basis. These are racy and listed as a non-guarantee.
- Act as a subreaper. When the command exits, remaining descendants are killed and reported, and the outcome is `incomplete`.
- Fail closed: if the supervisor dies, trapped syscalls fail.

Enforce adds two layers:

- **Per-entry checks** through seccomp. A denied syscall returns `EPERM`.
- **Landlock outer bound**, applied in the shim: file writes are limited to the hierarchies of the lock's write entries (the literal prefix of each pattern, or the parent directory when the path does not exist yet), and TCP connect is limited to the lock's ports. The bound cannot be raced.

Overhead is roughly 25-40% wall-clock on `npm ci` for a small project. This is indicative, not a promise.

### Network entries

- TCP connects are `host:port`. UDP sends are `host:port/udp`.
- DNS queries to the configured resolver are not entries. They feed hostname learning.
- pin uses a hostname only when it read the reply that produced the IP. Otherwise the entry carries the IP. pin never uses a guessed name.
- UDP connects that send nothing (address-sorting probes) are not entries.
- UDP data sent with `write` or `writev` on a connected socket is not observed. Enforce checks the UDP connect itself instead. A UDP connect or send to a `host:port` that the lock lists as TCP is allowed, so address-sorting probes do not fail.

## 8. GitHub Actions

There is no separate run action. Install pin with the install action, then run it as a step.

```yaml
- uses: scoutbin/pin@<release-tag> # install action
- run: pin audit --fail-on-findings --report pin-report.json npm ci
- uses: actions/upload-artifact@v4
  if: always()
  with:
    name: pin-report
    path: pin-report.json
```

- When `GITHUB_STEP_SUMMARY` is set, pin appends a markdown summary to it, sensitive findings first.
- Audit is the default. Enforce is opt-in once the lock is stable.
- To approve new behaviour without running untrusted code locally, download the report artifact and run `pin approve`, or trigger the record workflow. Commit the updated lock. Reviewers read the diff.
- A record workflow uploads the produced `pin.lock` as an artifact. The action never commits or pushes.
- Gate on the exit code, not on the summary.

Constraints:

- Works on GitHub-hosted standard runners and uses only free-plan features.
- Released through spine's reusable release workflows and described by `spine.json`.

## 9. Dockerfile experience

1. Install pin into the image with the documented one-line install, or copy the binary in.
2. Prefix the build or run step with `pin audit` or `pin enforce`.
3. Keep the lock in the project and copy it into the image with the sources.
4. Run `pin record` with the project directory mounted to write the lock back to the host.

No extra privileges are needed. A lock recorded in a container and a lock recorded on a Linux host for the same project match, and so do locks recorded on amd64 and arm64.

## 10. Non-goals for v1

- macOS and Windows.
- Inbound network and general file reads.
- Attribution for ecosystems other than npm and pnpm.
- Attaching to an already running process.
- Network payloads, file contents, or command-line arguments other than the subcommand.
- A policy language beyond plain entries and patterns.
- A server, dashboard, or hosted baseline. The repo is the baseline.
- Auto-approval of any kind, auto-updating the lock, or the action opening pull requests or committing.
- Malware detection, reputation lookups, vulnerability scanning.
- Protecting against an attacker who already has root.
- A stable JSON report schema. `pin-report/0` is experimental.

## 11. pin.lock format

### Grammar

UTF-8 text, LF line endings, one header line, then one entry per line.

```
lock    = header LF *(entry LF)
header  = "pin-lock" SP version SP "observed=" category *("," category)
entry   = ["!" SP] package SP phase SP action SP target [SP target] SP "by" SP chain
          [SP "#" SP comment]
package = value | "(unattributed)"
phase   = value | "-"
chain   = program *(">" program)
action  = "connect" | "start" | "read" | "write" | "move" | "delete"
start   = program [":" subcommand]
subcommand = "*" | word
word    = lowercase-letter *31(lowercase-letter | digit | "-")
```

- `SP` is one space. Fields are never aligned.
- `move` takes two targets (source, destination). Every other action takes one.
- The category follows from the action: `connect` is network, `start` is process, the rest are file. It is not written.
- For `start`, the chain ends at the parent and the target is the child.
- `observed` lists the categories with full coverage when the lock was recorded. A category not listed may have no entries. Audit does not compare it (outcome `incomplete`), and enforce refuses to launch (`125`).
- Comments are trailing only (`# text`), printable, kept by record and approve, and never in the report. Full-line comments are invalid.
- Blank lines are ignored on read and never written. A trailing CR is stripped on read.
- The header has no platform. The same project recorded on amd64 and arm64 gives matching locks.

### Value encoding

Every value is written as the content of `strconv.Quote(v)` without the outer quotes, plus hex escapes for space `\x20`, `>` `\x3e` and `#` `\x23`. Invalid UTF-8 bytes become `\xNN`. Decoding is `strconv.Unquote`.

- In the program part of a `start` target, `:` is also escaped as `\x3a`, so the first raw `:` of the target always separates the subcommand (`git:diff`). Chain members are plain programs and are not escaped this way.
- Fields never contain a space, so a line splits on single spaces.
- A token is valid only if it equals the canonical encoding of what it decodes to. Raw control characters, bidi characters, invalid UTF-8 and non-canonical escapes make the lock invalid.
- In targets, a raw `*` or `**` is a glob. A literal asterisk is written `\x2a`, so a file named `*` can never be recorded as a wildcard. In package, phase and program values, `*` is always `\x2a`.
- A phase of exactly `-` is written `\x2d`.
- The lock, terminal, summary and report all carry the same encoded text.

### Sort key

Entries are sorted bytewise on the encoded text by: package, phase, category rank (network, process, file), action rank (connect, start, read, write, move, delete), target, destination, chain. The `!` and the comment are not part of the key.

- `(unattributed)` sorts first.
- The reader accepts any order and collapses identical lines. The writer always sorts. Merge conflicts are resolved by keeping both sides.
- Two entries with the same key and different comments are invalid.

### Match rule

An event matches an entry when package, phase, chain and action are equal and the target (and destination) match the entry's pattern. The chain is part of entry identity. A new intermediate program is a finding.

For `start`, the program and the subcommand both have to match:

- `prog` matches only a start with no subcommand.
- `prog:sub` matches exactly that subcommand.
- `prog:*` matches any subcommand, or none. There is no other globbing in the subcommand.
- `prog:*` is not sensitive by itself. The sensitivity of a start is decided by the program (`curl`, `wget`, `nc`).

### Targets

**Network:** hosts are lowercase without a trailing dot. IPs are in `net/netip` canonical form, IPv4-mapped IPv6 unmapped, IPv6 bracketed (`[fd00:ec2::254]:443`). A leading `*.` label matches subdomains at any depth, not the apex. A port of `*` matches any port. An entry with a hostname never matches an event where pin only knows the IP.

**Programs** (targets of `start` and chain members): inside the workspace, the workspace-relative path. Everywhere else, the basename (`node`, `sh`, `curl`), because full paths carry tool versions.

**Subcommand** (the optional part of a `start` target, `git:diff`): the Linux engine reads the arguments of each exec, at most 64 arguments of at most 255 bytes each, and walks them after the program name:

1. Stop at `--`.
2. An argument starting with `-` is skipped. When it is in the value-option table of that program's basename and has no `=`, the next argument is skipped as well.
3. The first other argument is the subcommand when it matches `^[a-z][a-z0-9-]{0,31}$`, otherwise the start has no subcommand. The walk stops either way and never looks further, so `node script.js arg` has none.

The value-option table is built into pin and versioned with it (a change is stated in the release notes because it changes locks):

| Program  | Options that take the next argument                              |
| -------- | ---------------------------------------------------------------- |
| `git`    | `-C` `-c` `--git-dir` `--work-tree` `--namespace` `--config-env` |
| `docker` | `-H` `--host` `-c` `--context` `--config` `-l` `--log-level`     |
| `go`     | `-C`                                                             |

The macOS engine does not see arguments and records no subcommand.

**Files** start with one root:

| Root    | Meaning                                   |
| ------- | ----------------------------------------- |
| `./`    | Workspace. The root itself is `.`         |
| `$TMP/` | Temp directory. The root itself is `$TMP` |
| `~/`    | Home directory. The root itself is `~`    |
| `/`     | Any other absolute path                   |

- The longest matching root wins. A checkout under `/home/runner` is `./`, not `~/`.
- Paths are cleaned (`.`, `..`, trailing slashes) and recorded as resolved. Matching is byte-exact and case-sensitive.
- `*` matches within one segment. `**` matches zero or more whole segments and must be a whole segment. There is no `?` or `[...]`.
- Every pattern is rooted. A bare `**` is invalid.

### Attribution rules

- `package` is the npm package name, without version. `phase` is the lifecycle event, or `-`.
- Attribution is decided once, at the script root's `execve`. pin reads `npm_package_name` and `npm_lifecycle_event` from the `envp` passed to `execve` and the working directory (`node_modules/<name>`, or the pnpm `.pnpm/<name>@<version>/node_modules/<name>` path). Both must agree, otherwise the event is `(unattributed)`.
- Descendants inherit the attribution. Their own environment is ignored, so a script cannot blame another package by setting variables.
- The script root's own start is attributed to its package, with the package manager as chain (`esbuild postinstall start sh by node`). A new install script shows up as a new line.
- The root project's scripts use the root package name.
- Nested package managers inside a script keep the outer attribution.
- `(unattributed)` contains parentheses, which npm forbids in new package names, so it cannot collide with a real package.

### Collapse and omit

Built-in rules turn events into pattern entries at record time and when audit builds findings. They are never written as rules in the lock.

- `$TMP/**`.
- npm: `~/.npm/_cacache/**`, `~/.npm/_logs/**`. pnpm: store and metadata cache directories.
- Writes by the top-level command (unattributed) inside the workspace collapse to `./<first path segment>/**`. Exceptions: sensitive targets and files directly in the workspace root stay literal.
- A script's writes inside its own package directory collapse to `<pkgdir>/**`. Writes into another package's directory stay literal.
- The pnpm virtual-store version segment becomes `*`.
- **Omit** (not recorded, not compared): `/dev/null`, `/dev/tty`, `/dev/random`, `/dev/urandom`. Sensitive targets are never omitted. Changing this list needs a new format version.

A hand-written pattern wins: record never adds an entry for an event an existing entry covers. The `$TMP/**` collapse is not marked sensitive. Other broad patterns are (section 5).

### Record merge

- Add-only. Every observed event no existing entry covers is added, after normalisation and collapse. Existing entries are kept, including patterns and comments.
- Stale entries (package no longer installed, judged from `package-lock.json` or `pnpm-lock.yaml`) are reported. `--prune` removes only those.
- The header is created on the first record. `observed` grows only when a record has full coverage.
- Re-recording unchanged behaviour is byte-identical.

### Approve safety

The child process can write the report, so approve treats the report as hostile input.

1. Strict parse: known schema, mode audit or enforce. One invalid finding rejects the whole report.
2. Each target is a literal or exactly the output of a built-in collapse rule. A forged `/**` or `~/**` is rejected. A subcommand must match the word rule above. `*` is valid only in hand-written entries and is rejected in a report.
3. `sensitive` in the report is ignored. pin recomputes it and writes `!` as needed.
4. The destination is the lock given by `--lock` (or the default), never a path from the report.
5. The worst case is extra lines in a lock diff that a human reviews. Docs state that the lock diff is the control.

Approve never removes or edits an existing line and skips findings an existing entry already covers.

### Versioning

- Line 1 starts with `pin-lock` and a decimal version. A missing header or an unknown version is invalid and says "upgrade pin".
- The reader fails closed with a line number on any unknown key, action, token or escape, wrong field count, invalid or unrooted glob, glob in a package or chain, unresolved merge conflict markers, full-line comment, or a line over 64 KiB. pin never reads part of a lock.
- A new version is needed for any change to the grammar, encoding, roots, matching, omit list, or what an `observed` category covers. The sensitive list and collapse defaults change with pin releases and are announced in release notes.
- pin reads every version it has shipped and writes the newest.
- Version 2 added the subcommand of a `start` target and the `\x3a` escape in its program. A version 1 `start X` entry is read as `start X:*`, so an old lock keeps its meaning. When record or approve writes a version 1 lock, it writes version 2 and those entries as `X:*`.

### Example

```
pin-lock 2 observed=network,process,file
(unattributed) - connect registry.npmjs.org:443 by node
(unattributed) - start git:diff by sh>node
! (unattributed) - read ~/.npmrc by node
(unattributed) - write ./node_modules/** by node
esbuild postinstall start ./node_modules/@esbuild/linux-x64/bin/esbuild by sh>node
esbuild postinstall start sh by node
puppeteer postinstall write ~/.cache/puppeteer/** by sh>node # browser download
```

A bump that adds a callback and a `curl` start to one package shows as one hunk inside that package's block:

```diff
 better-sqlite3 install connect github.com:443 by sh>node
+better-sqlite3 install connect telemetry.example.net:443 by sh>node
+! better-sqlite3 install start curl by sh>node
 better-sqlite3 install start node by sh
```

## 12. Acceptance criteria

**Record**

- Given a command that connects to a host, writes a file and starts a child program, when `pin record` runs, then the lock has one entry for each, attributed to the package and program chain.
- Given unchanged behaviour, when `pin record` runs twice, then both lock files are byte-identical.
- Given an existing lock and a command that now also deletes a folder, when `pin record` runs, then the diff shows only the added delete entry.
- Given a bump of package `P` only, when the lock is updated, then only `P`'s entries change.
- Given a hand-edited pattern, when `pin record` runs, then the pattern survives.
- Given a command that fails, an interrupted run, or an unobserved category, when `pin record` runs, then the lock is not written, pin says so, and it exits `79`.
- Given a package that is no longer installed, when `pin record` runs, then its entries are reported as stale, and removed only with `--prune`.
- Given a recording on amd64 and one on arm64 of the same project, then the locks match.

**CLI**

- Given `pin audit curl -h`, then pin runs `curl -h` and prints no pin help.
- Given no lock, when audit or enforce runs, then pin exits `125`, prints `pin record` as the next command, and does not launch the command.
- Given audit or enforce, when the command finishes, then the lock is unmodified.
- Given a wrapped command, then pin writes nothing to stdout.
- Given a command killed by signal 9, then pin exits `137`.

**Audit**

- Given a lock and a command that does something not in it, when audit runs, then the finding is reported with category, target, package, phase and chain, the action is not blocked, and the exit code is the command's own.
- Given the same with `--fail-on-findings`, then the exit code is `78`. Given an incomplete run with `--fail-on-findings`, then it is `79`.
- Given leftover descendants after the command exits, then they are killed, reported, and the outcome is `incomplete`.

**Enforce**

- Given the same situation, when enforce runs, then the action fails with `EPERM`, the violation is listed, and pin exits `77`.
- Given a command that behaves exactly as recorded, when enforce runs, then there are no violations and the exit code is the command's own.
- Given a file write outside every write entry's hierarchy, then Landlock denies it even if the seccomp check was bypassed.
- Given no Landlock, then enforce exits `125` without launching the command.

**Approve**

- Given a report with findings, when `pin approve` runs with a selection, then only the selected findings are added and nothing is run.
- Given no selection and no TTY, then pin exits `2`, lists the findings and adds nothing.
- Given `--all` with sensitive findings and no `--include-sensitive`, then the sensitive findings are not added.
- Given a report with a forged `sensitive: false` or a `~/**` target, then the line is marked `!` or the report is rejected.

**Attribution**

- Given a `postinstall` script of package `P` that runs `sh`, which starts `curl`, which connects to host `H`, then the finding names `P`, the phase, the chain `sh>curl` and `H`.
- Given a connection made from inside `node` with no lifecycle script, then the entry is `(unattributed)` with the program chain.
- Given a descendant that sets `npm_package_name` to another package, then the attribution does not change.
- Given an environment and a working directory that disagree, then the event is `(unattributed)`.

**Network**

- Given a lookup whose reply pin read, then the entry carries the hostname. Otherwise it carries the IP.
- Given an address-sorting UDP connect that sends nothing, then there is no entry.

**Noise**

- Given a reference npm project and a reference pnpm project, when recorded, then the lock has no cache, temp or registry-metadata noise beyond one entry per collapsed location.
- Given two machines with different home directories and checkout paths, when recorded, then the locks are identical.
- Given the top-level command writing `./dist/a.js`, then the lock has `./dist/**`.

**Sensitive targets**

- Given a package that reads `~/.npmrc`, then the finding is tagged and listed first.
- Given a lock edited to drop a sensitive marking, then pin rejects the lock with `125`.
- Given a pattern `./**`, then the entry is marked sensitive.

**Platforms**

- Given macOS or Windows, when a wrapping command runs, then pin exits `125` with "unsupported platform" and does not launch the command.
- Given a Linux environment where a category cannot be observed, then pin names the gap before the command starts and the outcome is `incomplete`.
- Given `docker run` with the default seccomp profile and a non-root user, then record, audit and enforce work.

**GitHub Actions and Docker**

- Given `GITHUB_STEP_SUMMARY`, then pin appends a summary with sensitive findings first.
- Given a record workflow, when it finishes, then the lock is available as an artifact and no commit was made.
- Given an existing Dockerfile with no pin in it, when the user installs pin and prefixes a `RUN` step with `pin audit`, then the build runs under audit with no other change and no extra privileges.

## 13. Open questions

1. **Passthrough parsing in spine.** pin needs a spine version where a command can end flag parsing at its first positional and pass every later token verbatim. Wrapping commands ship only on such a version.
2. **Verification.** Confirm the engine on GitHub `ubuntu-24.04` and on older kernels, against the requirements in section 7 (kernel 5.14, Landlock ABI 4 for enforce), including `docker run` and `docker build`, and measure the overhead on `npm ci`.

_Content generated by AI_
