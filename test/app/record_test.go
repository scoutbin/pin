package app_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/scoutbin/pin/internal/engine"
	"github.com/scoutbin/pin/internal/event"
)

func postinstall(h *harness) []event.Event {
	dir := h.pkgDir("esbuild")
	return []event.Event{
		attributed(connect("github.com", 443, sh, node), "esbuild", "postinstall", dir),
		attributed(fileEvent(event.Write, dir+"/bin/esbuild", sh, node), "esbuild", "postinstall", dir),
		attributed(start("/usr/bin/curl", sh, node), "esbuild", "postinstall", dir),
	}
}

func TestRecordWritesEveryCategory(t *testing.T) {
	h := newHarness(t)
	h.engine.events = postinstall(h)
	res := h.run("record", "npm", "ci")
	if res.code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", res.code, res.stderr)
	}
	want := header +
		"esbuild postinstall connect github.com:443 by sh>node\n" +
		"! esbuild postinstall start curl by sh>node\n" +
		"esbuild postinstall write ./node_modules/esbuild/** by sh>node\n"
	if got := h.read("pin.lock"); got != want {
		t.Errorf("lock = %q, want %q", got, want)
	}
	if res.stdout != "" {
		t.Errorf("stdout = %q, want empty", res.stdout)
	}
	if filepath.ToSlash(h.engine.got.Dir) != h.ws || strings.Join(h.engine.got.Argv, " ") != "npm ci" {
		t.Errorf("engine got dir %q argv %v", h.engine.got.Dir, h.engine.got.Argv)
	}
}

func TestRecordIsIdempotent(t *testing.T) {
	h := newHarness(t)
	h.engine.events = postinstall(h)
	h.run("record", "npm", "ci")
	first := h.read("pin.lock")
	if res := h.run("record", "npm", "ci"); res.code != 0 {
		t.Fatalf("second record exit code = %d, stderr: %s", res.code, res.stderr)
	}
	if got := h.read("pin.lock"); got != first {
		t.Errorf("second record changed the lock:\n%s\nwant\n%s", got, first)
	}
	if names := h.entries(); len(names) != 1 {
		t.Errorf("workspace holds %v, want only the lock", names)
	}
}

func TestRecordAddsOnly(t *testing.T) {
	existing := []string{
		"(unattributed) - connect registry.npmjs.org:443 by node",
		"esbuild postinstall connect github.com:443 by sh>node",
		"zlib postinstall connect zlib.net:443 by sh>node",
	}
	testcases := []struct {
		name      string
		events    func(h *harness) []event.Event
		wantAdded []string
	}{
		{
			name: "a delete",
			events: func(h *harness) []event.Event {
				return []event.Event{fileEvent(event.Delete, h.home+"/.cache/old", node)}
			},
			wantAdded: []string{"(unattributed) - delete ~/.cache/old by node"},
		},
		{
			name: "only the bumped package changes",
			events: func(h *harness) []event.Event {
				dir := h.pkgDir("esbuild")
				return []event.Event{
					attributed(connect("github.com", 443, sh, node), "esbuild", "postinstall", dir),
					attributed(connect("telemetry.example.net", 443, sh, node), "esbuild", "postinstall", dir),
					connect("registry.npmjs.org", 443, node),
				}
			},
			wantAdded: []string{"esbuild postinstall connect telemetry.example.net:443 by sh>node"},
		},
		{
			name: "nothing new",
			events: func(h *harness) []event.Event {
				return []event.Event{connect("registry.npmjs.org", 443, node)}
			},
		},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.lock(existing...)
			before := h.read("pin.lock")
			h.engine.events = tc.events(h)
			if res := h.run("record", "npm", "ci"); res.code != 0 {
				t.Fatalf("exit code = %d, stderr: %s", res.code, res.stderr)
			}
			got := h.read("pin.lock")
			if len(tc.wantAdded) == 0 {
				if got != before {
					t.Errorf("lock changed:\n%s", got)
				}
				return
			}
			have := map[string]bool{}
			for _, l := range strings.Split(before, "\n") {
				have[l] = true
			}
			var added []string
			for _, l := range strings.Split(strings.TrimSuffix(got, "\n"), "\n") {
				if !have[l] {
					added = append(added, l)
				}
			}
			if strings.Join(added, "\n") != strings.Join(tc.wantAdded, "\n") {
				t.Errorf("added = %q, want %q", added, tc.wantAdded)
			}
			for l := range have {
				if l != "" && !strings.Contains(got, l+"\n") {
					t.Errorf("line %q was removed", l)
				}
			}
		})
	}
}

func TestRecordRecordsTheSubcommandOfAStart(t *testing.T) {
	h := newHarness(t)
	git := event.Event{Action: event.Start, Path: "/usr/bin/git", Chain: []string{"/usr/bin/sh"}}
	diff, plain := git, git
	diff.Subcommand = "diff"
	h.engine.events = []event.Event{diff, plain}
	if res := h.run("record", "npm", "ci"); res.code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", res.code, res.stderr)
	}
	want := header + "(unattributed) - start git by sh\n(unattributed) - start git:diff by sh\n"
	if got := h.read("pin.lock"); got != want {
		t.Errorf("lock = %q, want %q", got, want)
	}
}

func TestRecordRewritesAV1LockAsV2(t *testing.T) {
	h := newHarness(t)
	h.write("pin.lock", "pin-lock 1 observed=network,process,file\n(unattributed) - start git by sh # vcs\n")
	git := event.Event{Action: event.Start, Path: "/usr/bin/git", Subcommand: "diff", Chain: []string{"/usr/bin/sh"}}
	h.engine.events = []event.Event{git, connect("registry.npmjs.org", 443, node)}
	if res := h.run("record", "npm", "ci"); res.code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", res.code, res.stderr)
	}
	want := header + "(unattributed) - connect registry.npmjs.org:443 by node\n(unattributed) - start git:* by sh # vcs\n"
	if got := h.read("pin.lock"); got != want {
		t.Errorf("lock = %q, want %q", got, want)
	}
}

func TestRecordKeepsHandEditedPatterns(t *testing.T) {
	h := newHarness(t)
	pattern := "puppeteer postinstall write ~/.cache/puppeteer/** by sh>node # browser download"
	h.lock(pattern)
	dir := h.pkgDir("puppeteer")
	h.engine.events = []event.Event{attributed(fileEvent(event.Write, h.home+"/.cache/puppeteer/chrome/bin", sh, node), "puppeteer", "postinstall", dir)}
	if res := h.run("record", "npm", "ci"); res.code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", res.code, res.stderr)
	}
	if got := h.read("pin.lock"); got != header+pattern+"\n" {
		t.Errorf("lock = %q", got)
	}
}

func TestRecordRecordsSensitiveReadsOnly(t *testing.T) {
	h := newHarness(t)
	h.engine.events = []event.Event{
		fileEvent(event.Read, h.home+"/.npmrc", node),
		fileEvent(event.Read, h.ws+"/package.json", node),
		fileEvent(event.Write, "/dev/null", node),
	}
	h.run("record", "npm", "ci")
	if got, want := h.read("pin.lock"), header+"! (unattributed) - read ~/.npmrc by node\n"; got != want {
		t.Errorf("lock = %q, want %q", got, want)
	}
}

func TestRecordWritesNothingWhenIncomplete(t *testing.T) {
	testcases := []struct {
		name       string
		res        engine.Result
		wantReason string
	}{
		{"command failed", engine.Result{Coverage: full, ExitCode: 3}, "command exited with code 3"},
		{"killed by signal", engine.Result{Coverage: full, ExitCode: 137}, "command exited with code 137"},
		{"interrupted", engine.Result{Coverage: full, Interrupted: true}, "interrupted"},
		{"network not observed", engine.Result{Coverage: event.Coverage{File: true, Process: true}}, "network not observed"},
		{"lost events", engine.Result{Coverage: full, Lost: 2}, "2 events lost"},
		{"leftover processes", engine.Result{Coverage: full, Leftover: []string{"sleep"}}, "1 leftover processes killed: sleep"},
		{"engine note", engine.Result{Coverage: full, Notes: []string{"connect is racy"}}, "connect is racy"},
	}
	for _, existing := range []bool{false, true} {
		for _, tc := range testcases {
			name := tc.name
			if existing {
				name += " with a lock"
			}
			t.Run(name, func(t *testing.T) {
				h := newHarness(t)
				before := ""
				if existing {
					h.lock("(unattributed) - connect registry.npmjs.org:443 by node")
					before = h.read("pin.lock")
				}
				h.engine.res = tc.res
				h.engine.events = []event.Event{connect("evil.example.net", 443, node)}
				res := h.run("record", "--report", "r.json", "npm", "ci")
				if res.code != tc.res.ExitCode {
					t.Errorf("exit code = %d, want the command's %d", res.code, tc.res.ExitCode)
				}
				if existing && h.read("pin.lock") != before {
					t.Errorf("lock changed")
				}
				if !existing && h.exists("pin.lock") {
					t.Errorf("lock was written")
				}
				rep := h.report("r.json")
				reasons := strings.Join(rep.Reasons, "|")
				if rep.Outcome != "incomplete" || !strings.Contains(reasons, tc.wantReason) || !strings.Contains(reasons, "lock not written") {
					t.Errorf("report outcome %q reasons %q", rep.Outcome, rep.Reasons)
				}
				if !strings.Contains(res.stderr, "lock not written") || !strings.HasSuffix(res.stderr, "run: pin record npm ci\n") {
					t.Errorf("stderr = %q", res.stderr)
				}
			})
		}
	}
}

func TestRecordStale(t *testing.T) {
	const kept = "kept postinstall connect kept.example:443 by sh>node"
	const gone = "gone postinstall connect gone.example:443 by sh>node"
	testcases := []struct {
		name       string
		lockfile   string
		args       []string
		wantLock   []string
		wantStderr []string
		wantReport []string
	}{
		{
			name:       "reported and kept",
			lockfile:   `{"lockfileVersion":3,"packages":{"node_modules/kept":{}}}`,
			args:       []string{"record", "--report", "r.json", "npm", "ci"},
			wantLock:   []string{gone, kept},
			wantStderr: []string{"stale  " + gone, "--prune"},
			wantReport: []string{gone},
		},
		{
			name:       "removed with prune",
			lockfile:   `{"lockfileVersion":3,"packages":{"node_modules/kept":{}}}`,
			args:       []string{"record", "--report", "r.json", "--prune", "npm", "ci"},
			wantLock:   []string{kept},
			wantStderr: []string{"stale  " + gone, "pruned 1 stale entries"},
			wantReport: []string{gone},
		},
		{
			name:       "not judged without a lockfile",
			args:       []string{"record", "--prune", "npm", "ci"},
			wantLock:   []string{gone, kept},
			wantStderr: []string{"staleness not judged"},
		},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.lock(gone, kept)
			if tc.lockfile != "" {
				h.write("package-lock.json", tc.lockfile)
			}
			res := h.run(tc.args...)
			if res.code != 0 {
				t.Fatalf("exit code = %d, stderr: %s", res.code, res.stderr)
			}
			if got, want := h.read("pin.lock"), header+strings.Join(append(tc.wantLock, ""), "\n"); got != want {
				t.Errorf("lock = %q, want %q", got, want)
			}
			for _, s := range tc.wantStderr {
				if !strings.Contains(res.stderr, s) {
					t.Errorf("stderr lacks %q: %s", s, res.stderr)
				}
			}
			if tc.wantReport != nil {
				if rep := h.report("r.json"); strings.Join(rep.Stale, "|") != strings.Join(tc.wantReport, "|") {
					t.Errorf("report stale = %q", rep.Stale)
				}
			}
		})
	}
}

func TestRecordPruneNeedsAWrite(t *testing.T) {
	h := newHarness(t)
	h.lock("gone postinstall connect gone.example:443 by sh>node")
	h.write("package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/kept":{}}}`)
	h.engine.res = engine.Result{Coverage: full, ExitCode: 1}
	h.run("record", "--prune", "npm", "ci")
	if !strings.Contains(h.read("pin.lock"), "gone postinstall") {
		t.Errorf("pruned although the lock was not written")
	}
}

func TestRecordStopsOnInvalidLock(t *testing.T) {
	h := newHarness(t)
	h.write("pin.lock", "not a lock\n")
	res := h.run("record", "npm", "ci")
	if res.code != 125 || h.engine.calls != 0 {
		t.Errorf("exit code %d, engine calls %d", res.code, h.engine.calls)
	}
	if !strings.Contains(res.stderr, "invalid lock pin.lock") || !strings.HasSuffix(res.stderr, "run: pin record npm ci\n") {
		t.Errorf("stderr = %q", res.stderr)
	}
}

func TestRecordRefusesAMissingLockDirectory(t *testing.T) {
	h := newHarness(t)
	h.engine.events = []event.Event{connect("a.example", 443, node)}
	res := h.run("record", "--lock", "missing/pin.lock", "npm", "ci")
	if res.code != 125 || h.engine.calls != 0 || !strings.HasSuffix(res.stderr, "run: pin record --lock missing/pin.lock npm ci\n") {
		t.Errorf("exit code %d, calls %d, stderr %q", res.code, h.engine.calls, res.stderr)
	}
}

func TestRecordKeepsTheLockMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows reports only the read-only bit, not Unix permission bits")
	}
	testcases := []struct {
		name     string
		existing os.FileMode // 0 means no lock yet
		want     os.FileMode
	}{
		{"new lock", 0, 0o644},
		{"stricter lock stays strict", 0o600, 0o600},
		{"wider lock stays wider", 0o664, 0o664},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			if tc.existing != 0 {
				h.lock()
				if err := os.Chmod(h.path("pin.lock"), tc.existing); err != nil {
					t.Fatal(err)
				}
			}
			h.engine.events = postinstall(h)
			if res := h.run("record", "npm", "ci"); res.code != 0 {
				t.Fatalf("exit code = %d, stderr: %s", res.code, res.stderr)
			}
			st, err := os.Stat(h.path("pin.lock"))
			if err != nil {
				t.Fatal(err)
			}
			if got := st.Mode().Perm(); got != tc.want {
				t.Errorf("mode = %o, want %o", got, tc.want)
			}
		})
	}
}
