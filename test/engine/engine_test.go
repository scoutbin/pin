//go:build linux

package engine_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/scoutbin/pin/internal/engine"
	"github.com/scoutbin/pin/internal/event"
)

// helperRun runs one helper scenario and returns its results and events.
func helperRun(t *testing.T, dir string, check func(event.Event) bool, op string, args ...string) (map[string]string, []event.Event) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(workdir(t), "out")
	cfg := engine.Config{Argv: append([]string{exe, helperMarker, op, out}, args...), Dir: dir, Check: check}
	res, events, err := run(t, cfg)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("helper %s: exit %d, err %v", op, res.ExitCode, err)
	}
	b, _ := os.ReadFile(out)
	got := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			got[k] = v
		}
	}
	return got, events
}

func TestOpenEmulation(t *testing.T) {
	testcases := []struct {
		name   string
		setup  func(t *testing.T, dir string)
		op     string
		args   func(dir string) []string
		out    func(dir string) map[string]string
		events func(dir string) []want
	}{
		{
			name:  "relative to cwd",
			setup: func(t *testing.T, dir string) { mustWrite(t, dir+"/a/f.txt", "A\n", 0o644) },
			op:    "open-rel",
			args:  func(dir string) []string { return []string{dir + "/a", "f.txt"} },
			out:   func(string) map[string]string { return map[string]string{"content": "A"} },
			events: func(dir string) []want {
				return []want{{Action: event.Read, Path: dir + "/a/f.txt", Exactly: 1}}
			},
		},
		{
			name:  "relative to dirfd",
			setup: func(t *testing.T, dir string) { mustWrite(t, dir+"/b/f.txt", "B\n", 0o644) },
			op:    "open-dirfd",
			args:  func(dir string) []string { return []string{dir + "/b", "f.txt"} },
			out:   func(string) map[string]string { return map[string]string{"content": "B"} },
			events: func(dir string) []want {
				return []want{{Action: event.Read, Path: dir + "/b/f.txt", Exactly: 1}}
			},
		},
		{
			name: "proc self and thread-self name the caller",
			op:   "open-self",
		},
		{
			name:  "dev fd names the caller's descriptor",
			setup: func(t *testing.T, dir string) { mustWrite(t, dir+"/c.txt", "C\n", 0o644) },
			op:    "open-devfd",
			args:  func(dir string) []string { return []string{dir + "/c.txt"} },
			out:   func(string) map[string]string { return map[string]string{"content": "C"} },
		},
		{
			name: "umask of the caller applies to created files",
			op:   "umask-create",
			args: func(dir string) []string { return []string{dir + "/u", "027"} },
			out:  func(string) map[string]string { return map[string]string{"errno": "ok", "mode": "640"} },
			events: func(dir string) []want {
				return []want{{Action: event.Write, Path: dir + "/u", Exactly: 1}}
			},
		},
		{
			name:  "close-on-exec follows the caller's flags",
			setup: func(t *testing.T, dir string) { mustWrite(t, dir+"/d.txt", "D", 0o644) },
			op:    "cloexec",
			args:  func(dir string) []string { return []string{dir + "/d.txt"} },
			out:   func(string) map[string]string { return map[string]string{"cloexec": "1", "plain": "0"} },
		},
		{
			name: "missing file returns ENOENT without an event",
			op:   "open",
			args: func(dir string) []string { return []string{dir + "/missing", "rdonly"} },
			out:  func(string) map[string]string { return map[string]string{"errno": "ENOENT"} },
			events: func(dir string) []want {
				return []want{{Action: event.Read, Path: dir + "/missing", Absent: true}}
			},
		},
		{
			name: "create exclusive succeeds once",
			op:   "excl",
			args: func(dir string) []string { return []string{dir + "/e"} },
			out:  func(string) map[string]string { return map[string]string{"first": "ok", "second": "EEXIST"} },
		},
		{
			name:  "nofollow dot of a dirfd",
			setup: openRootTree,
			op:    "openat",
			args:  func(dir string) []string { return []string{dir + "/r", ".", "nofollow,directory,rdonly"} },
			out:   func(string) map[string]string { return map[string]string{"errno": "ok"} },
		},
		{
			name:  "nofollow subdirectory of a dirfd",
			setup: openRootTree,
			op:    "openat",
			args:  func(dir string) []string { return []string{dir + "/r", "sub", "nofollow,directory,rdonly"} },
			out:   func(string) map[string]string { return map[string]string{"errno": "ok"} },
		},
		{
			name:  "nofollow dot below a subdirectory",
			setup: openRootTree,
			op:    "openat",
			args:  func(dir string) []string { return []string{dir + "/r", "sub/.", "nofollow,directory,rdonly"} },
			out:   func(string) map[string]string { return map[string]string{"errno": "ok"} },
		},
		{
			name:  "nofollow file with nofollow",
			setup: openRootTree,
			op:    "openat",
			args:  func(dir string) []string { return []string{dir + "/r", "sub/f.txt", "nofollow,rdonly"} },
			out:   func(string) map[string]string { return map[string]string{"errno": "ok"} },
		},
		{
			name:  "nofollow symlink with nofollow",
			setup: openRootTree,
			op:    "openat",
			args:  func(dir string) []string { return []string{dir + "/r", "link", "nofollow,rdonly"} },
			out:   func(string) map[string]string { return map[string]string{"errno": "ELOOP"} },
		},
		{
			name:  "nofollow symlink to a directory with nofollow and directory",
			setup: openRootTree,
			op:    "openat",
			args:  func(dir string) []string { return []string{dir + "/r", "linkdir", "nofollow,directory,rdonly"} },
			out:   func(string) map[string]string { return map[string]string{"errno": "ENOTDIR"} },
		},
		{
			name: "openat2 resolve flags are kept",
			setup: func(t *testing.T, dir string) {
				mustWrite(t, dir+"/g/in.txt", "x", 0o644)
				mustWrite(t, dir+"/in.txt", "x", 0o644)
			},
			op:   "beneath",
			args: func(dir string) []string { return []string{dir + "/g", "in.txt"} },
			out:  func(string) map[string]string { return map[string]string{"inside": "ok", "escape": "EXDEV"} },
		},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			dir := workdir(t)
			if tc.setup != nil {
				tc.setup(t, dir)
			}
			var args []string
			if tc.args != nil {
				args = tc.args(dir)
			}
			got, events := helperRun(t, dir, nil, tc.op, args...)
			if tc.op == "open-self" {
				if got["pid"] == "" || got["pid"] != got["statuspid"] || got["tid"] != got["threadtid"] {
					t.Errorf("proc paths resolved for another process: %v", got)
				}
			}
			if tc.out != nil {
				for k, v := range tc.out(dir) {
					if got[k] != v {
						t.Errorf("%s = %q, want %q (all %v)", k, got[k], v, got)
					}
				}
			}
			if tc.events != nil {
				assertEvents(t, events, tc.events(dir))
			}
		})
	}
}

func openRootTree(t *testing.T, dir string) {
	mustWrite(t, dir+"/r/sub/f.txt", "R\n", 0o644)
	for name, target := range map[string]string{"link": "sub/f.txt", "linkdir": "sub"} {
		if err := os.Symlink(target, dir+"/r/"+name); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOpenClassification(t *testing.T) {
	testcases := []struct {
		name   string
		flags  string
		action event.Action
		exists bool
	}{
		{"read only", "rdonly", event.Read, true},
		{"write only", "wronly", event.Write, true},
		{"read write", "rdwr", event.Write, true},
		{"create", "rdonly,creat", event.Write, false},
		{"truncate with read access", "rdonly,trunc", event.Write, true},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			dir := workdir(t)
			if tc.exists {
				mustWrite(t, dir+"/f", "x", 0o644)
			}
			_, events := helperRun(t, dir, nil, "open", dir+"/f", tc.flags)
			assertEvents(t, events, []want{{Action: tc.action, Path: dir + "/f", Exactly: 1}})
		})
	}

	t.Run("tmpfile is a write", func(t *testing.T) {
		dir := workdir(t)
		_, events := helperRun(t, dir, nil, "open", dir, "wronly,tmpfile")
		for _, ev := range events {
			if ev.Action == event.Write && strings.HasPrefix(ev.Path, dir+"/") {
				return
			}
		}
		t.Errorf("no write event beneath %s: %+v", dir, events)
	})
}

func TestShellEvents(t *testing.T) {
	testcases := []struct {
		name   string
		script string
		env    func(dir string) []string
		setup  func(t *testing.T, dir string)
		wants  func(t *testing.T, dir string) []want
	}{
		{
			name:   "grandchild chains",
			script: `sh -c 'sh -c "echo x > w; true"; true'; true`,
			wants: func(t *testing.T, dir string) []want {
				sh := realPath(t, "sh")
				return []want{
					{Action: event.Write, Path: dir + "/w", Chain: []string{sh, sh, sh}, Exactly: 1},
					{Action: event.Start, Path: sh, Chain: []string{sh}, Exactly: 1},
					{Action: event.Start, Path: sh, Chain: []string{sh, sh}, Exactly: 1},
				}
			},
		},
		{
			name:   "rename and unlink",
			script: `echo a > a; mv a b; rm b; true`,
			wants: func(t *testing.T, dir string) []want {
				sh, mv, rm := realPath(t, "sh"), realPath(t, "mv"), realPath(t, "rm")
				return []want{
					{Action: event.Move, Path: dir + "/a", Dest: dir + "/b", Chain: []string{sh, mv}, Exactly: 1},
					{Action: event.Delete, Path: dir + "/b", Chain: []string{sh, rm}, Exactly: 1},
					{Action: event.Start, Path: mv, Subcommand: "a", Chain: []string{sh}, Exactly: 1},
				}
			},
		},
		{
			name:   "paths through a symlinked directory name the real directory",
			script: `echo a > real/a; mv link/a link/b; mv link/b real/c; rm link/../link/c; true`,
			setup: func(t *testing.T, dir string) {
				mustWrite(t, dir+"/real/keep", "", 0o644)
				mustSymlink(t, "real", dir+"/link")
			},
			wants: func(t *testing.T, dir string) []want {
				return []want{
					{Action: event.Move, Path: dir + "/real/a", Dest: dir + "/real/b", Exactly: 1},
					{Action: event.Move, Path: dir + "/real/b", Dest: dir + "/real/c", Exactly: 1},
					{Action: event.Delete, Path: dir + "/real/c", Exactly: 1},
				}
			},
		},
		{
			name:   "links",
			script: `echo a > a; ln -s a s; ln a h; true`,
			wants: func(t *testing.T, dir string) []want {
				return []want{
					{Action: event.Write, Path: dir + "/s", Exactly: 1},
					{Action: event.Write, Path: dir + "/h", Exactly: 1},
				}
			},
		},
		{
			name:   "failed unlink is not an event",
			script: `rm -f missing; true`,
			wants: func(t *testing.T, dir string) []want {
				return []want{{Action: event.Delete, Path: dir + "/missing", Absent: true}}
			},
		},
		{
			name:   "start records the subcommand by the shape rule",
			script: `git --no-pager -C work diff; git cat-file --batch; git --version; git ./run.sh; git; true`,
			env: func(dir string) []string {
				return []string{"PATH=" + dir + "/bin:" + os.Getenv("PATH")}
			},
			setup: func(t *testing.T, dir string) { mustWrite(t, dir+"/bin/git", "#!/bin/sh\nexit 0\n", 0o755) },
			wants: func(t *testing.T, dir string) []want {
				git := dir + "/bin/git"
				return []want{
					{Action: event.Start, Path: git, Subcommand: "diff", Exactly: 1},
					{Action: event.Start, Path: git, Subcommand: "cat-file", Exactly: 1},
					{Action: event.Start, Path: git, Exactly: 3},
				}
			},
		},
		{
			name:   "path search yields one start",
			script: `ls > /dev/null; true`,
			env: func(dir string) []string {
				return []string{"PATH=" + dir + "/none:" + dir + "/plain:" + os.Getenv("PATH")}
			},
			setup: func(t *testing.T, dir string) { mustWrite(t, dir+"/plain/ls", "not executable", 0o644) },
			wants: func(t *testing.T, dir string) []want {
				return []want{
					{Action: event.Start, Path: realPath(t, "ls"), Exactly: 1},
					{Action: event.Start, Path: dir + "/plain/ls", Absent: true},
					{Action: event.Start, Path: dir + "/none/ls", Absent: true},
				}
			},
		},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			dir := workdir(t)
			if tc.setup != nil {
				tc.setup(t, dir)
			}
			cfg := shell(dir, tc.script)
			if tc.env != nil {
				cfg.Env = tc.env(dir)
			}
			res, events, err := run(t, cfg)
			if err != nil || res.ExitCode != 0 {
				t.Fatalf("exit %d, err %v", res.ExitCode, err)
			}
			if !res.Coverage.File || !res.Coverage.Process || !res.Coverage.Network || res.Lost != 0 {
				t.Errorf("coverage %+v lost %d", res.Coverage, res.Lost)
			}
			assertEvents(t, events, tc.wants(t, dir))
		})
	}
}

func TestAttribution(t *testing.T) {
	const root = "rootpkg"
	testcases := []struct {
		name   string
		script string // run in the workspace; %PKG% is the package directory
		pkgDir string // relative to the workspace
		wants  func(t *testing.T, dir string) []want
	}{
		{
			name:   "node_modules package",
			pkgDir: "node_modules/foo",
			script: `cd node_modules/foo && npm_package_name=foo npm_lifecycle_event=postinstall sh -c 'echo x > marker; true'; true`,
			wants: func(t *testing.T, dir string) []want {
				sh, p := realPath(t, "sh"), dir+"/node_modules/foo"
				return []want{
					{Action: event.Write, Path: p + "/marker", Package: "foo", Phase: "postinstall", PkgDir: p, Chain: []string{sh}, Exactly: 1},
					{Action: event.Start, Path: sh, Package: "foo", Phase: "postinstall", PkgDir: p, Chain: []string{sh}, Exactly: 1},
				}
			},
		},
		{
			name:   "environment spanning several pages",
			pkgDir: "node_modules/foo",
			script: `i=0; while [ $i -lt 200 ]; do export PAD$i=$(printf '%090d' $i); i=$((i+1)); done; cd node_modules/foo && npm_package_name=foo npm_lifecycle_event=postinstall sh -c 'echo x > marker; true'; true`,
			wants: func(t *testing.T, dir string) []want {
				p := dir + "/node_modules/foo"
				return []want{{Action: event.Write, Path: p + "/marker", Package: "foo", Phase: "postinstall", PkgDir: p, Exactly: 1}}
			},
		},
		{
			name:   "scoped package",
			pkgDir: "node_modules/@s/foo",
			script: `cd node_modules/@s/foo && npm_package_name=@s/foo npm_lifecycle_event=install sh -c 'echo x > marker; true'; true`,
			wants: func(t *testing.T, dir string) []want {
				p := dir + "/node_modules/@s/foo"
				return []want{{Action: event.Write, Path: p + "/marker", Package: "@s/foo", Phase: "install", PkgDir: p, Exactly: 1}}
			},
		},
		{
			name:   "pnpm virtual store package",
			pkgDir: "node_modules/.pnpm/foo@1.0.0/node_modules/foo",
			script: `cd node_modules/.pnpm/foo@1.0.0/node_modules/foo && npm_package_name=foo npm_lifecycle_event=install sh -c 'echo x > marker; true'; true`,
			wants: func(t *testing.T, dir string) []want {
				p := dir + "/node_modules/.pnpm/foo@1.0.0/node_modules/foo"
				return []want{{Action: event.Write, Path: p + "/marker", Package: "foo", Phase: "install", PkgDir: p, Exactly: 1}}
			},
		},
		{
			name:   "workspace root package",
			pkgDir: ".",
			script: `npm_package_name=` + root + ` npm_lifecycle_event=build sh -c 'echo x > marker; true'; true`,
			wants: func(t *testing.T, dir string) []want {
				return []want{{Action: event.Write, Path: dir + "/marker", Package: root, Phase: "build", PkgDir: dir, Exactly: 1}}
			},
		},
		{
			name:   "descendant cannot change the attribution",
			pkgDir: "node_modules/foo",
			script: `cd node_modules/foo && npm_package_name=foo npm_lifecycle_event=install sh -c 'npm_package_name=bar npm_lifecycle_event=x sh -c "echo x > marker; true"; true'; true`,
			wants: func(t *testing.T, dir string) []want {
				sh, p := realPath(t, "sh"), dir+"/node_modules/foo"
				return []want{
					{Action: event.Write, Path: p + "/marker", Package: "foo", Phase: "install", PkgDir: p, Chain: []string{sh, sh}, Exactly: 1},
					{Action: event.Start, Path: sh, Package: "foo", Phase: "install", PkgDir: p, Chain: []string{sh}, Exactly: 2},
				}
			},
		},
		{
			name:   "env and directory disagree",
			pkgDir: "node_modules/foo",
			script: `cd node_modules/foo && npm_package_name=bar npm_lifecycle_event=install sh -c 'echo x > marker; true'; true`,
			wants: func(t *testing.T, dir string) []want {
				sh := realPath(t, "sh")
				return []want{{Action: event.Write, Path: dir + "/node_modules/foo/marker", Chain: []string{sh, sh}, Exactly: 1}}
			},
		},
		{
			name:   "directory is not a package",
			pkgDir: "other",
			script: `cd other && npm_package_name=foo npm_lifecycle_event=install sh -c 'echo x > marker; true'; true`,
			wants: func(t *testing.T, dir string) []want {
				return []want{{Action: event.Write, Path: dir + "/other/marker", Exactly: 1}}
			},
		},
		{
			name:   "pnpm store entry of another package",
			pkgDir: "node_modules/.pnpm/bar@1.0.0/node_modules/foo",
			script: `cd node_modules/.pnpm/bar@1.0.0/node_modules/foo && npm_package_name=foo npm_lifecycle_event=install sh -c 'echo x > marker; true'; true`,
			wants: func(t *testing.T, dir string) []want {
				return []want{{Action: event.Write, Path: dir + "/node_modules/.pnpm/bar@1.0.0/node_modules/foo/marker", Exactly: 1}}
			},
		},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			dir := workdir(t)
			mustWrite(t, dir+"/package.json", `{"name":"`+root+`"}`, 0o644)
			if err := os.MkdirAll(filepath.Join(dir, tc.pkgDir), 0o755); err != nil {
				t.Fatal(err)
			}
			res, events, err := run(t, shell(dir, tc.script))
			if err != nil || res.ExitCode != 0 {
				t.Fatalf("exit %d, err %v", res.ExitCode, err)
			}
			assertEvents(t, events, tc.wants(t, dir))
		})
	}
}

func TestEnforceDeniesWithEPERM(t *testing.T) {
	testcases := []struct {
		name   string
		script string
		deny   func(dir string, ev event.Event) bool
		after  func(t *testing.T, dir string)
		wants  func(dir string) []want
	}{
		{
			name:   "write open",
			script: `echo x > denied; true`,
			deny:   func(dir string, ev event.Event) bool { return ev.Action == event.Write && ev.Path == dir+"/denied" },
			after:  func(t *testing.T, dir string) { notExists(t, dir+"/denied") },
			wants: func(dir string) []want {
				return []want{{Action: event.Write, Path: dir + "/denied", Blocked: true, Exactly: 1}}
			},
		},
		{
			name:   "rename",
			script: `echo a > a; mv a b; true`,
			deny:   func(dir string, ev event.Event) bool { return ev.Action == event.Move },
			after: func(t *testing.T, dir string) {
				notExists(t, dir+"/b")
				if !exists(dir + "/a") {
					t.Error("source was moved")
				}
			},
			wants: func(dir string) []want {
				return []want{{Action: event.Move, Path: dir + "/a", Dest: dir + "/b", Blocked: true, Exactly: 1}}
			},
		},
		{
			name:   "unlink",
			script: `echo a > a; rm a; true`,
			deny:   func(dir string, ev event.Event) bool { return ev.Action == event.Delete },
			after: func(t *testing.T, dir string) {
				if !exists(dir + "/a") {
					t.Error("file was removed")
				}
			},
			wants: func(dir string) []want {
				return []want{{Action: event.Delete, Path: dir + "/a", Blocked: true, Exactly: 1}}
			},
		},
		{
			name:   "start",
			script: `touch marker; true`,
			deny: func(dir string, ev event.Event) bool {
				return ev.Action == event.Start && filepath.Base(ev.Path) == "touch"
			},
			after: func(t *testing.T, dir string) { notExists(t, dir+"/marker") },
			wants: func(dir string) []want {
				return []want{{Action: event.Start, Path: realPathOf("touch"), Subcommand: "marker", Chain: nil, Blocked: true}}
			},
		},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			dir := workdir(t)
			cfg := shell(dir, tc.script)
			cfg.Check = func(ev event.Event) bool { return !tc.deny(dir, ev) }
			res, events, err := run(t, cfg)
			if err != nil || res.ExitCode != 0 {
				t.Fatalf("exit %d, err %v", res.ExitCode, err)
			}
			tc.after(t, dir)
			assertEvents(t, events, tc.wants(dir))
		})
	}
}

func TestEnforceReportsEPERMToTheCaller(t *testing.T) {
	dir := workdir(t)
	deny := func(ev event.Event) bool { return ev.Path != dir+"/denied" }
	got, _ := helperRun(t, dir, deny, "open", dir+"/denied", "wronly,creat")
	if got["errno"] != "EPERM" {
		t.Errorf("errno = %q, want EPERM", got["errno"])
	}
	notExists(t, dir+"/denied")
}

func TestLandlockBound(t *testing.T) {
	testcases := []struct {
		name   string
		writes func(dir string) []string
		roots  func(dir string) []string
		exist  []string // relative paths that must exist afterwards
		absent []string // relative paths that must not exist afterwards
	}{
		{
			name:   "writes beneath the bound only",
			writes: func(dir string) []string { return []string{dir + "/allowed"} },
			exist:  []string{"allowed/f", "allowed/sub", "tmp/t", "outside/pre"},
			absent: []string{"outside/f", "outside/d", "outside/g", "allowed/pre"},
		},
		{
			name:   "missing bound path falls back to its nearest existing parent beneath a root",
			writes: func(dir string) []string { return []string{dir + "/allowed/new/deeper"} },
			roots:  func(dir string) []string { return []string{dir} },
			exist:  []string{"allowed/f", "allowed/sub", "tmp/t", "outside/pre"},
			absent: []string{"outside/f", "outside/d", "outside/g", "allowed/pre"},
		},
	}
	const script = `echo x > allowed/f; mkdir allowed/sub; echo x > $TMPDIR/t;` +
		` echo x > outside/f; mkdir outside/d; mv outside/pre allowed/pre; ln outside/pre outside/g; true`
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			dir := workdir(t)
			mustWrite(t, dir+"/allowed/keep", "", 0o644)
			mustWrite(t, dir+"/outside/pre", "", 0o644)
			if err := os.MkdirAll(dir+"/tmp", 0o755); err != nil {
				t.Fatal(err)
			}
			cfg := shell(dir, script)
			cfg.Env = append(os.Environ(), "TMPDIR="+dir+"/tmp")
			cfg.Check = func(event.Event) bool { return true }
			cfg.Bound = &engine.Bound{Writes: tc.writes(dir), AnyPort: true}
			if tc.roots != nil {
				cfg.Bound.Roots = tc.roots(dir)
			}
			res, _, err := run(t, cfg)
			if err != nil || res.ExitCode != 0 {
				t.Fatalf("exit %d, err %v", res.ExitCode, err)
			}
			for _, p := range tc.exist {
				if !exists(filepath.Join(dir, p)) {
					t.Errorf("%s missing", p)
				}
			}
			for _, p := range tc.absent {
				notExists(t, filepath.Join(dir, p))
			}
		})
	}
}

func TestIOUringSetupDenied(t *testing.T) {
	got, _ := helperRun(t, workdir(t), nil, "uring")
	if got["errno"] != "EPERM" {
		t.Errorf("errno = %q, want EPERM", got["errno"])
	}
}

func TestExitCodes(t *testing.T) {
	testcases := []struct {
		name   string
		script string
		code   int
	}{
		{"exit status", `exit 7`, 7},
		{"killed by SIGKILL", `kill -9 $$`, 137},
		{"killed by SIGTERM", `kill -TERM $$`, 143},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			res, _, err := run(t, shell(workdir(t), tc.script))
			if err != nil || res.ExitCode != tc.code {
				t.Errorf("exit %d, err %v, want %d", res.ExitCode, err, tc.code)
			}
		})
	}
}

func TestLaunchErrors(t *testing.T) {
	testcases := []struct {
		name  string
		argv  func(dir string) []string
		setup func(t *testing.T, dir string)
		want  error
	}{
		{"unknown command", func(string) []string { return []string{"pin-no-such-command"} }, nil, engine.ErrNotFound},
		{"missing path", func(dir string) []string { return []string{dir + "/missing"} }, nil, engine.ErrNotFound},
		{
			"not executable", func(dir string) []string { return []string{dir + "/plain"} },
			func(t *testing.T, dir string) { mustWrite(t, dir+"/plain", "x", 0o644) }, engine.ErrNotExecutable,
		},
		{
			"missing interpreter", func(dir string) []string { return []string{dir + "/script"} },
			func(t *testing.T, dir string) { mustWrite(t, dir+"/script", "#!/pin/no/interpreter\n", 0o755) }, engine.ErrNotFound,
		},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			dir := workdir(t)
			if tc.setup != nil {
				tc.setup(t, dir)
			}
			_, _, err := run(t, engine.Config{Argv: tc.argv(dir), Dir: dir})
			if !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestLeftoverProcessesAreKilledAndReported(t *testing.T) {
	dir := workdir(t)
	res, _, err := run(t, shell(dir, `sleep 300 > /dev/null 2>&1 & echo $! > pid; sleep 0.3; exit 0`))
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("exit %d, err %v", res.ExitCode, err)
	}
	if len(res.Leftover) != 1 || filepath.Base(res.Leftover[0]) != "sleep" {
		t.Errorf("leftover = %v, want [sleep]", res.Leftover)
	}
	b, _ := os.ReadFile(dir + "/pid")
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	if err := syscall.Kill(pid, 0); err == nil {
		t.Errorf("process %d is still alive", pid)
	}
}

func TestContextCancelInterrupts(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	res, err := engine.Run(ctx, engine.Config{Argv: []string{"sleep", "30"}})
	if err != nil || !res.Interrupted || res.ExitCode != 143 {
		t.Errorf("exit %d, interrupted %v, err %v", res.ExitCode, res.Interrupted, err)
	}
}

func TestHandlerPanicDoesNotHangTheTree(t *testing.T) {
	dir := workdir(t)
	check := func(ev event.Event) bool {
		if ev.Path == dir+"/boom" {
			panic("check failed")
		}
		return true
	}
	exe, _ := os.Executable()
	out := filepath.Join(workdir(t), "out")
	res, _, err := run(t, engine.Config{Argv: []string{exe, helperMarker, "open", out, dir + "/boom", "wronly,creat"}, Dir: dir, Check: check})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("exit %d, err %v", res.ExitCode, err)
	}
	b, _ := os.ReadFile(out)
	if !strings.Contains(string(b), "errno=EPERM") {
		t.Errorf("caller saw %q, want EPERM", b)
	}
	if res.Lost != 1 || res.Coverage.File || res.Coverage.Process || len(res.Notes) == 0 {
		t.Errorf("lost %d, coverage %+v, notes %v", res.Lost, res.Coverage, res.Notes)
	}
	notExists(t, dir+"/boom")
}

func TestEventsAreSerialized(t *testing.T) {
	var inflight, overlaps atomic.Int32
	cfg := shell(workdir(t), `for i in 1 2 3 4 5 6 7 8; do cat /dev/null & done; wait`)
	cfg.OnEvent = func(event.Event) {
		if inflight.Add(1) > 1 {
			overlaps.Add(1)
		}
		time.Sleep(time.Millisecond)
		inflight.Add(-1)
	}
	if _, _, err := run(t, cfg); err != nil {
		t.Fatal(err)
	}
	if overlaps.Load() != 0 {
		t.Errorf("OnEvent ran concurrently %d times", overlaps.Load())
	}
}

func notExists(t *testing.T, p string) {
	t.Helper()
	if exists(p) {
		t.Errorf("%s exists", p)
	}
}

func realPathOf(name string) string {
	p, _ := exec.LookPath(name)
	p, _ = filepath.EvalSymlinks(p)
	return p
}
