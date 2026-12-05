package app_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/scoutbin/pin/internal/engine"
	"github.com/scoutbin/pin/internal/event"
	"github.com/scoutbin/pin/internal/report"
)

const recorded = "(unattributed) - connect registry.npmjs.org:443 by node"

func TestPassthrough(t *testing.T) {
	testcases := []struct {
		name string
		args []string
		argv []string
	}{
		{"help flag belongs to the command", []string{"audit", "curl", "-h"}, []string{"curl", "-h"}},
		{"double dash after the command", []string{"audit", "--report", "r.json", "npm", "run", "test", "--", "--watch"}, []string{"npm", "run", "test", "--", "--watch"}},
		{"optional double dash before the command", []string{"audit", "--", "curl"}, []string{"curl"}},
		{"json flag after the command", []string{"enforce", "node", "--json"}, []string{"node", "--json"}},
		{"flags before the command", []string{"audit", "--fail-on-findings", "--lock", "pin.lock", "sh", "-c", "exit 1"}, []string{"sh", "-c", "exit 1"}},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.lock(recorded)
			res := h.run(tc.args...)
			if !slices.Equal(h.engine.got.Argv, tc.argv) {
				t.Errorf("argv = %q, want %q", h.engine.got.Argv, tc.argv)
			}
			if res.stdout != "" || strings.Contains(res.stderr, "Usage:") {
				t.Errorf("pin printed help or stdout: %q %q", res.stdout, res.stderr)
			}
		})
	}
}

func TestMissingCommand(t *testing.T) {
	for _, mode := range []string{"record", "audit", "enforce"} {
		t.Run(mode, func(t *testing.T) {
			h := newHarness(t)
			res := h.run(mode)
			if res.code != 2 || h.engine.calls != 0 || !strings.Contains(res.stderr, "run: pin "+mode+" <command...>") {
				t.Errorf("exit code %d, calls %d, stderr %q", res.code, h.engine.calls, res.stderr)
			}
		})
	}
}

func TestLockRequiredBeforeLaunch(t *testing.T) {
	testcases := []struct {
		name       string
		mode       string
		lockText   string
		wantStderr string
		wantNext   string
	}{
		{"audit without a lock", "audit", "", "no lock at pin.test.lock", "run: pin record --lock pin.test.lock npm test\n"},
		{"enforce without a lock", "enforce", "", "no lock at pin.test.lock", "run: pin record --lock pin.test.lock npm test\n"},
		{"audit with an invalid lock", "audit", "garbage\n", "invalid lock pin.test.lock", "run: pin audit --lock pin.test.lock npm test\n"},
		{"enforce with an invalid lock", "enforce", "garbage\n", "invalid lock pin.test.lock", "run: pin enforce --lock pin.test.lock npm test\n"},
		{"enforce with an unobserved category", "enforce", "pin-lock 2 observed=network\n", "the lock does not observe process, file", "run: pin record --lock pin.test.lock npm test\n"},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			if tc.lockText != "" {
				h.write("pin.test.lock", tc.lockText)
			}
			res := h.run(tc.mode, "--lock", "pin.test.lock", "npm", "test")
			if res.code != 125 || h.engine.calls != 0 {
				t.Errorf("exit code %d, engine calls %d", res.code, h.engine.calls)
			}
			if !strings.Contains(res.stderr, tc.wantStderr) || !strings.HasSuffix(res.stderr, tc.wantNext) {
				t.Errorf("stderr = %q, want %q ending in %q", res.stderr, tc.wantStderr, tc.wantNext)
			}
		})
	}
}

func TestEngineErrors(t *testing.T) {
	testcases := []struct {
		name     string
		mode     string
		err      error
		wantCode int
		wantText string
		wantNext string
	}{
		{"unsupported platform", "audit", engine.ErrUnsupported, 125, "unsupported platform", "run: pin audit npm test\n"},
		{"unsupported platform when recording", "record", engine.ErrUnsupported, 125, "unsupported platform", "run: pin record npm test\n"},
		{"not found", "audit", engine.ErrNotFound, 127, "command not found: npm", "run: pin audit npm test\n"},
		{"not executable", "enforce", engine.ErrNotExecutable, 126, "command not executable: npm", "run: pin enforce npm test\n"},
		{"landlock", "enforce", engine.ErrLandlock, 125, "Landlock is unavailable", "run: pin audit npm test\n"},
		{"write bound", "enforce", fmt.Errorf("%w: ./dist has no existing ancestor to bound it", engine.ErrBound), 125, "./dist has no existing ancestor", "run: pin audit npm test\n"},
		{"anything else", "audit", errors.New("engine: start: boom"), 125, "engine: start: boom", "run: pin audit npm test\n"},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.lock(recorded)
			h.engine.err = tc.err
			res := h.run(tc.mode, "npm", "test")
			if res.code != tc.wantCode || !strings.Contains(res.stderr, tc.wantText) || !strings.HasSuffix(res.stderr, tc.wantNext) {
				t.Errorf("exit code %d, stderr %q", res.code, res.stderr)
			}
			if res.stdout != "" {
				t.Errorf("stdout = %q", res.stdout)
			}
		})
	}
}

func TestLockUntouchedByAuditAndEnforce(t *testing.T) {
	for _, mode := range []string{"audit", "enforce"} {
		t.Run(mode, func(t *testing.T) {
			h := newHarness(t)
			h.lock(recorded)
			before, names := h.read("pin.lock"), h.entries()
			h.engine.events = []event.Event{connect("evil.example.net", 443, node)}
			h.run(mode, "--report", "r.json", "npm", "test")
			if h.read("pin.lock") != before {
				t.Errorf("lock changed")
			}
			if got := h.entries(); !slices.Equal(got, append(names, "r.json")) {
				t.Errorf("workspace holds %v", got)
			}
		})
	}
}

func TestExitCodes(t *testing.T) {
	evil := []event.Event{connect("evil.example.net", 443, node)}
	incomplete := engine.Result{Coverage: event.Coverage{File: true, Process: true}, ExitCode: 3}
	testcases := []struct {
		name        string
		args        []string
		events      []event.Event
		res         engine.Result
		wantCode    int
		wantOutcome string
	}{
		{"audit clean passes the command code", []string{"audit"}, nil, engine.Result{Coverage: full, ExitCode: 3}, 3, "clean"},
		{"audit clean exit 0", []string{"audit"}, nil, engine.Result{Coverage: full}, 0, "clean"},
		{"audit finding passes the command code", []string{"audit"}, evil, engine.Result{Coverage: full, ExitCode: 3}, 3, "findings"},
		{"audit finding with the gate", []string{"audit", "--fail-on-findings"}, evil, engine.Result{Coverage: full, ExitCode: 3}, 78, "findings"},
		{"audit finding with the gate and exit 0", []string{"audit", "--fail-on-findings"}, evil, engine.Result{Coverage: full}, 78, "findings"},
		{"audit incomplete passes the command code", []string{"audit"}, nil, incomplete, 3, "incomplete"},
		{"audit incomplete with the gate", []string{"audit", "--fail-on-findings"}, nil, incomplete, 79, "incomplete"},
		{"audit findings beat incomplete", []string{"audit", "--fail-on-findings"}, evil, incomplete, 78, "findings"},
		{"leftover processes are incomplete", []string{"audit", "--fail-on-findings"}, nil, engine.Result{Coverage: full, Leftover: []string{"sleep"}}, 79, "incomplete"},
		{"lost events are incomplete", []string{"audit", "--fail-on-findings"}, nil, engine.Result{Coverage: full, Lost: 1}, 79, "incomplete"},
		{"interruption is incomplete", []string{"audit", "--fail-on-findings"}, nil, engine.Result{Coverage: full, Interrupted: true, ExitCode: 130}, 79, "incomplete"},
		{"a command killed by signal 9", []string{"audit"}, nil, engine.Result{Coverage: full, ExitCode: 137}, 137, "clean"},
		{"enforce blocked", []string{"enforce"}, evil, engine.Result{Coverage: full, ExitCode: 3}, 77, "blocked"},
		{"enforce blocked beats the gate", []string{"enforce"}, evil, engine.Result{Coverage: full}, 77, "blocked"},
		{"enforce as recorded passes the command code", []string{"enforce"}, []event.Event{connect("registry.npmjs.org", 443, node)}, engine.Result{Coverage: full, ExitCode: 3}, 3, "clean"},
		{"enforce incomplete passes the command code", []string{"enforce"}, nil, incomplete, 3, "incomplete"},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.lock(recorded)
			h.engine.events, h.engine.res = tc.events, tc.res
			args := append(slices.Clone(tc.args), "--report", "r.json", "npm", "test")
			res := h.run(args...)
			if res.code != tc.wantCode {
				t.Errorf("exit code = %d, want %d\nstderr: %s", res.code, tc.wantCode, res.stderr)
			}
			rep := h.report("r.json")
			if rep.Outcome != tc.wantOutcome || rep.ExitCode != tc.wantCode || rep.Schema != "pin-report/0" || rep.Mode != tc.args[0] || rep.Lock != "pin.lock" {
				t.Errorf("report = %+v", rep)
			}
			if res.stdout != "" {
				t.Errorf("stdout = %q", res.stdout)
			}
		})
	}
}

func TestAuditReportsFindings(t *testing.T) {
	h := newHarness(t)
	h.lock(recorded)
	dir := h.pkgDir("esbuild")
	h.engine.res = engine.Result{Coverage: full, ExitCode: 4}
	h.engine.events = []event.Event{
		attributed(connect("telemetry.example.net", 443, sh, "/usr/bin/curl"), "esbuild", "postinstall", dir),
		fileEvent(event.Read, h.home+"/.npmrc", node),
		connect("telemetry.example.net", 443, node),
		attributed(connect("telemetry.example.net", 443, sh, "/usr/bin/curl"), "esbuild", "postinstall", dir),
		connect("registry.npmjs.org", 443, node),
		fileEvent(event.Read, h.ws+"/package.json", node),
	}
	res := h.run("audit", "--report", "r.json", "npm", "ci")
	if res.code != 4 {
		t.Errorf("exit code = %d, want the command's 4", res.code)
	}
	if h.engine.got.Check != nil || h.engine.got.Bound != nil {
		t.Errorf("audit must not block: check %v bound %v", h.engine.got.Check != nil, h.engine.got.Bound)
	}
	rep := h.report("r.json")
	if len(rep.Findings) != 3 {
		t.Fatalf("findings = %+v", rep.Findings)
	}
	first := rep.Findings[0]
	if !first.Sensitive || first.Line != "! (unattributed) - read ~/.npmrc by node" || first.Package != nil || first.Phase != nil || first.Category != "file" {
		t.Errorf("first finding = %+v", first)
	}
	if f := rep.Findings[1]; f.Line != "(unattributed) - connect telemetry.example.net:443 by node" {
		t.Errorf("second finding = %+v", f)
	}
	pkg := rep.Findings[2]
	if pkg.Sensitive || pkg.Category != "network" || pkg.Package == nil || *pkg.Package != "esbuild" || pkg.Phase == nil || *pkg.Phase != "postinstall" ||
		!slices.Equal(pkg.Chain, []string{"sh", "curl"}) || pkg.Line != "esbuild postinstall connect telemetry.example.net:443 by sh>curl" {
		t.Errorf("package finding = %+v", pkg)
	}
	if want := "pin approve r.json --lock pin.lock --finding " + pkg.ID; pkg.Approve != want {
		t.Errorf("approve = %q, want %q", pkg.Approve, want)
	}
	lines := strings.Split(strings.TrimSpace(res.stderr), "\n")
	if !strings.HasSuffix(lines[0], "! (unattributed) - read ~/.npmrc by node") || !strings.HasPrefix(lines[len(lines)-2], "pin audit: findings: 3 findings, 1 sensitive") ||
		lines[len(lines)-1] != "run: pin approve r.json --lock pin.lock" {
		t.Errorf("stderr = %q", res.stderr)
	}
}

func TestAuditNamesLockCategoriesItCannotCompare(t *testing.T) {
	h := newHarness(t)
	h.write("pin.lock", "pin-lock 2 observed=network\n"+recorded+"\n")
	res := h.run("audit", "--fail-on-findings", "--report", "r.json", "npm", "ci")
	rep := h.report("r.json")
	if res.code != 79 || rep.Outcome != "incomplete" || !strings.Contains(strings.Join(rep.Reasons, "|"), "process is not observed by the lock") {
		t.Errorf("exit code %d, report %+v", res.code, rep)
	}
}

func TestEnforce(t *testing.T) {
	h := newHarness(t)
	dir := h.pkgDir("esbuild")
	h.lock(
		recorded,
		"(unattributed) - write ./dist/** by node",
		"(unattributed) - write ~/.cache/tool/state/** by node",
		"esbuild postinstall connect github.com:8443 by sh>node",
	)
	cases := []struct {
		name  string
		ev    event.Event
		allow bool
	}{
		{"recorded connect", connect("registry.npmjs.org", 443, node), true},
		{"unrecorded host", connect("evil.example.net", 443, node), false},
		{"recorded write under a pattern", fileEvent(event.Write, h.ws+"/dist/a/b.js", node), true},
		{"unrecorded write", fileEvent(event.Write, h.ws+"/src/a.js", node), false},
		{"non-sensitive read", fileEvent(event.Read, h.ws+"/package.json", node), true},
		{"sensitive read", fileEvent(event.Read, h.home+"/.ssh/id_rsa", node), false},
		{"omitted device", fileEvent(event.Write, "/dev/null", node), true},
		{"attributed connect", attributed(connect("github.com", 8443, sh, node), "esbuild", "postinstall", dir), true},
		{"other package, same behaviour", attributed(connect("github.com", 8443, sh, node), "other", "postinstall", h.pkgDir("other")), false},
		{"udp probe to a recorded tcp destination", udp(connect("registry.npmjs.org", 443, node)), true},
		{"udp to an unrecorded destination", udp(connect("evil.example.net", 443, node)), false},
	}
	if err := os.MkdirAll(h.home+"/.cache", 0o755); err != nil {
		t.Fatal(err)
	}
	h.engine.res = engine.Result{Coverage: full, ExitCode: 3}
	for _, tc := range cases {
		h.engine.events = append(h.engine.events, tc.ev)
	}
	res := h.run("enforce", "--report", "r.json", "npm", "test")
	cfg := h.engine.got
	for _, tc := range cases {
		if got := cfg.Check(tc.ev); got != tc.allow {
			t.Errorf("%s: Check = %v, want %v", tc.name, got, tc.allow)
		}
	}
	if res.code != 77 {
		t.Errorf("exit code = %d, want 77", res.code)
	}
	if got := len(h.report("r.json").Findings); got != 5 {
		t.Errorf("violations = %d, want 5", got)
	}

	wantWrites := []string{h.ws + "/dist", h.home + "/.cache/tool/state"}
	if cfg.Bound == nil || !slices.Equal(cfg.Bound.Writes, wantWrites) || !slices.Equal(cfg.Bound.Roots, []string{h.ws, h.home, h.tmp}) || !slices.Equal(cfg.Bound.TCPPorts, []uint16{443, 8443}) || cfg.Bound.AnyPort {
		t.Errorf("bound = %+v, want writes %v", cfg.Bound, wantWrites)
	}
}

func TestEnforceBoundOpensWildcardPorts(t *testing.T) {
	h := newHarness(t)
	h.lock("! (unattributed) - connect registry.npmjs.org:* by node")
	h.run("enforce", "npm", "test")
	if b := h.engine.got.Bound; b == nil || !b.AnyPort || len(b.Writes) != 0 {
		t.Errorf("bound = %+v", b)
	}
}

func TestSensitiveTargets(t *testing.T) {
	testcases := []struct {
		name     string
		lockText string
		wantCode int
	}{
		{"dropped marking", "(unattributed) - read ~/.npmrc by node", 125},
		{"marking kept", "! (unattributed) - read ~/.npmrc by node", 0},
		{"broad pattern without marking", "(unattributed) - write ./** by node", 125},
		{"broad pattern marked", "! (unattributed) - write ./** by node", 0},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.lock(tc.lockText)
			res := h.run("audit", "npm", "test")
			if res.code != tc.wantCode || (tc.wantCode == 125) != (h.engine.calls == 0) {
				t.Errorf("exit code %d, calls %d, stderr %q", res.code, h.engine.calls, res.stderr)
			}
		})
	}
}

func TestJSONStderrIsOneReport(t *testing.T) {
	testcases := []struct {
		name        string
		setup       func(h *harness)
		args        []string
		wantCode    int
		wantOutcome string
	}{
		{"findings", func(h *harness) {
			h.lock(recorded)
			h.engine.events = []event.Event{connect("evil.example.net", 443, node)}
		}, []string{"audit"}, 0, "findings"},
		{"clean", func(h *harness) { h.lock(recorded) }, []string{"enforce"}, 0, "clean"},
		{"blocked", func(h *harness) {
			h.lock(recorded)
			h.engine.events = []event.Event{connect("evil.example.net", 443, node)}
		}, []string{"enforce"}, 77, "blocked"},
		{"record", func(h *harness) { h.engine.events = []event.Event{connect("a.example", 443, node)} }, []string{"record"}, 0, "clean"},
		{"missing lock", func(h *harness) {}, []string{"audit"}, 125, "error"},
		{"engine error", func(h *harness) { h.lock(recorded); h.engine.err = engine.ErrNotFound }, []string{"audit"}, 127, "error"},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			tc.setup(h)
			res := h.run(append(append([]string{"--json"}, tc.args...), "npm", "test")...)
			if res.code != tc.wantCode || res.stdout != "" {
				t.Errorf("exit code %d, stdout %q", res.code, res.stdout)
			}
			dec := json.NewDecoder(strings.NewReader(res.stderr))
			dec.DisallowUnknownFields()
			var rep report.Report
			if err := dec.Decode(&rep); err != nil {
				t.Fatalf("stderr is not a report: %v\n%s", err, res.stderr)
			}
			if _, err := dec.Token(); !errors.Is(err, io.EOF) {
				t.Errorf("stderr holds more than one object: %q", res.stderr)
			}
			if rep.Outcome != tc.wantOutcome || rep.ExitCode != tc.wantCode {
				t.Errorf("report = %+v", rep)
			}
			if tc.wantOutcome == "error" && rep.Next == "" {
				t.Errorf("error report has no next command")
			}
		})
	}
}

func TestReportWriteFailure(t *testing.T) {
	h := newHarness(t)
	h.lock(recorded)
	res := h.run("audit", "--report", "missing/r.json", "npm", "test")
	if res.code != 125 || !strings.Contains(res.stderr, "cannot write the report") || !strings.HasSuffix(res.stderr, "run: pin audit npm test\n") {
		t.Errorf("exit code %d, stderr %q", res.code, res.stderr)
	}
}

func TestJobSummary(t *testing.T) {
	h := newHarness(t)
	h.lock(recorded)
	summary := h.path("summary.md")
	t.Setenv("GITHUB_STEP_SUMMARY", summary)
	if err := os.WriteFile(summary, []byte("earlier step\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.engine.events = []event.Event{
		connect("evil.example.net", 443, node),
		fileEvent(event.Read, h.home+"/.npmrc", node),
	}
	if res := h.run("audit", "npm", "ci"); res.code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", res.code, res.stderr)
	}
	got := h.read("summary.md")
	sensitive, plain := strings.Index(got, "read &#126;"), strings.Index(got, "evil&#46;example")
	if !strings.HasPrefix(got, "earlier step\n") || sensitive < 0 || plain < 0 || sensitive > plain {
		t.Errorf("summary = %q", got)
	}
}

func TestJobSummaryEscapesHostileTargets(t *testing.T) {
	hostile := []string{
		"<img src=x onerror=alert(1)>|[click](http://evil.example)`",
		"<!--",
		"a|b|c|d|e|f",
		"[x]: http://evil.example\n# heading",
	}
	h := newHarness(t)
	h.lock(recorded)
	summary := h.path("summary.md")
	t.Setenv("GITHUB_STEP_SUMMARY", summary)
	for _, name := range hostile {
		h.engine.events = append(h.engine.events, fileEvent(event.Write, h.home+"/"+name, node))
	}
	h.engine.events = append(h.engine.events, attributed(fileEvent(event.Write, h.home+"/x", node), "<b>pkg</b>", "post|install", h.pkgDir("x")))
	if res := h.run("audit", "npm", "ci"); res.code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", res.code, res.stderr)
	}
	got := h.read("summary.md")
	for _, bad := range []string{"<img", "<!--", "<b>", "](", "\n# heading", "`"} {
		if strings.Contains(got, bad) {
			t.Errorf("summary contains %q:\n%s", bad, got)
		}
	}
	for _, row := range strings.Split(got, "\n") {
		if strings.HasPrefix(row, "|") && strings.Count(row, "|") != 7 {
			t.Errorf("table row has %d pipes: %s", strings.Count(row, "|"), row)
		}
	}
	if rows := strings.Count(got, "\n| ") - 2; rows != len(hostile)+1 {
		t.Errorf("finding rows = %d, want %d\n%s", rows, len(hostile)+1, got)
	}
}

func TestHumanOutputEscapesTerminalControls(t *testing.T) {
	h := newHarness(t)
	h.lock(recorded)
	h.engine.res = engine.Result{Coverage: full, Notes: []string{"\x1b]0;owned\x07"}}
	h.engine.events = []event.Event{fileEvent(event.Write, h.home+"/\x1b[2Jx\u202e", node)}
	res := h.run("audit", "npm", "ci")
	if strings.ContainsAny(res.stderr, "\x1b\x07\u202e") {
		t.Errorf("stderr carries control characters: %q", res.stderr)
	}
}

func TestColourFollowsTheTerminalMode(t *testing.T) {
	for _, colour := range []bool{false, true} {
		h := newHarness(t)
		h.color = colour
		h.lock(recorded)
		h.engine.events = []event.Event{fileEvent(event.Read, h.home+"/"+rc, node)}
		res := h.run("audit", "npm", "ci")
		if got := strings.Contains(res.stderr, "\x1b["); got != colour {
			t.Errorf("colour %v: stderr %q", colour, res.stderr)
		}
	}
}
