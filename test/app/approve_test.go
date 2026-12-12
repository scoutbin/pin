package app_test

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/scoutbin/pin/internal/engine"
	"github.com/scoutbin/pin/internal/event"
	"github.com/scoutbin/pin/internal/lock"
	"github.com/scoutbin/pin/internal/report"
)

const (
	lineA   = "(unattributed) - connect telemetry.example.net:443 by node"
	lineB   = "esbuild postinstall connect github.com:443 by sh>node"
	lineC   = "(unattributed) - write ./dist/** by node"
	lineS   = "! (unattributed) - read ~/.npmrc by node"
	lineCrl = "! esbuild postinstall start curl by sh>node"
)

// finding builds the finding pin itself would report for a lock line.
func finding(t *testing.T, line string) report.Finding {
	t.Helper()
	l, err := lock.Parse(strings.NewReader(header + line + "\n"))
	if err != nil || len(l.Entries) != 1 {
		t.Fatalf("line %q: %v", line, err)
	}
	e := l.Entries[0]
	f := report.Finding{ID: lock.ID(e), Line: lock.Line(e), Category: string(e.Action.Category()), Sensitive: e.Sensitive, Chain: e.Chain}
	if e.Package != lock.Unattributed {
		f.Package = &e.Package
		if e.Phase != lock.NoPhase {
			f.Phase = &e.Phase
		}
	}
	return f
}

func (h *harness) reportFile(name string, findings ...report.Finding) {
	h.t.Helper()
	h.rawReport(name, report.Report{Schema: report.Schema, Mode: "audit", Lock: "pin.lock", Outcome: "findings", Reasons: []string{}, Findings: findings})
}

func (h *harness) rawReport(name string, rep any) {
	h.t.Helper()
	data, err := json.Marshal(rep)
	if err != nil {
		h.t.Fatal(err)
	}
	h.write(name, string(data))
}

func addedLines(before, after string) []string {
	have := map[string]bool{}
	for _, l := range strings.Split(before, "\n") {
		have[l] = true
	}
	var added []string
	for _, l := range strings.Split(strings.TrimSuffix(after, "\n"), "\n") {
		if !have[l] {
			added = append(added, l)
		}
	}
	slices.Sort(added)
	return added
}

func TestApproveSelection(t *testing.T) {
	a, b, c, s, crl := finding(t, lineA), finding(t, lineB), finding(t, lineC), finding(t, lineS), finding(t, lineCrl)
	liar := crl
	liar.Sensitive = false
	testcases := []struct {
		name       string
		findings   []report.Finding
		args       []string
		wantCode   int
		wantAdded  []string
		wantStderr string
	}{
		{"one finding", []report.Finding{a, b, c}, []string{"--finding", b.ID}, 0, []string{lineB}, ""},
		{"finding list", []report.Finding{a, b, c}, []string{"--finding", a.ID + "," + c.ID}, 0, []string{lineA, lineC}, ""},
		{"package", []report.Finding{a, b, c}, []string{"--package", "esbuild"}, 0, []string{lineB}, ""},
		{"unattributed package", []report.Finding{a, b, c}, []string{"--package", "(unattributed)"}, 0, []string{lineA, lineC}, ""},
		{"all", []report.Finding{a, b, c}, []string{"--all"}, 0, []string{lineA, lineB, lineC}, ""},
		{"all skips sensitive", []report.Finding{a, s, crl}, []string{"--all"}, 0, []string{lineA}, "not added (sensitive)"},
		{"all with sensitive", []report.Finding{a, s, crl}, []string{"--all", "--include-sensitive"}, 0, []string{lineA, lineS, lineCrl}, ""},
		{"package skips sensitive", []report.Finding{a, s}, []string{"--package", "(unattributed)"}, 0, []string{lineA}, "not added (sensitive)"},
		{"forged sensitive false still marked", []report.Finding{liar}, []string{"--all", "--include-sensitive"}, 0, []string{lineCrl}, ""},
		{"forged sensitive false still needs the flag", []report.Finding{liar}, []string{"--all"}, 0, nil, "not added (sensitive)"},
		{"named sensitive finding needs the flag", []report.Finding{a, s}, []string{"--finding", s.ID}, 2, nil, "finding " + s.ID + " is sensitive"},
		{"named sensitive finding with the flag", []report.Finding{a, s}, []string{"--finding", s.ID, "--include-sensitive"}, 0, []string{lineS}, ""},
		{"unknown finding", []report.Finding{a}, []string{"--finding", "000000000000"}, 2, nil, "no finding 000000000000"},
		{"unknown package", []report.Finding{a}, []string{"--package", "nope"}, 2, nil, "no finding for package nope"},
		{"all with a selection", []report.Finding{a}, []string{"--all", "--finding", a.ID}, 2, nil, "--all cannot be combined"},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.lock(recorded)
			before := h.read("pin.lock")
			h.reportFile("r.json", tc.findings...)
			res := h.run(append([]string{"approve", "r.json"}, tc.args...)...)
			if res.code != tc.wantCode {
				t.Errorf("exit code = %d, want %d\nstderr: %s", res.code, tc.wantCode, res.stderr)
			}
			slices.Sort(tc.wantAdded)
			if got := addedLines(before, h.read("pin.lock")); !slices.Equal(got, tc.wantAdded) {
				t.Errorf("added = %q, want %q", got, tc.wantAdded)
			}
			if !strings.Contains(res.stderr, tc.wantStderr) {
				t.Errorf("stderr = %q, want %q in it", res.stderr, tc.wantStderr)
			}
			if h.engine.calls != 0 || res.stdout != "" {
				t.Errorf("approve ran a command or wrote stdout: calls %d, stdout %q", h.engine.calls, res.stdout)
			}
		})
	}
}

func TestApproveSkipsCoveredFindings(t *testing.T) {
	h := newHarness(t)
	h.lock("(unattributed) - write ./dist/** by node # build output")
	before := h.read("pin.lock")
	h.reportFile("r.json", finding(t, "(unattributed) - write ./dist/** by node"))
	res := h.run("approve", "r.json", "--all")
	if res.code != 0 || h.read("pin.lock") != before || !strings.Contains(res.stderr, "skipped 1 findings already covered") {
		t.Errorf("exit code %d, stderr %q", res.code, res.stderr)
	}
}

func TestApproveWithoutSelection(t *testing.T) {
	a, b, s := finding(t, lineA), finding(t, lineB), finding(t, lineS)
	testcases := []struct {
		name        string
		interactive bool
		json        bool
		stdin       string
		wantCode    int
		wantAdded   []string
	}{
		{"no terminal", false, false, "y\ny\n", 2, nil},
		{"no terminal with json", false, true, "", 2, nil},
		{"terminal confirms some", true, false, "y\nn\n", 0, []string{lineA}},
		{"terminal answers yes in full", true, false, "YES\nyes\n", 0, []string{lineA, lineB}},
		{"terminal declines everything", true, false, "\nno\n", 0, nil},
		{"terminal input ends early", true, false, "y\n", 0, []string{lineA}},
		{"json never prompts", true, true, "y\ny\n", 2, nil},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.lock(recorded)
			before := h.read("pin.lock")
			h.reportFile("r.json", a, b, s)
			h.interactive, h.stdin = tc.interactive, tc.stdin
			args := []string{"approve", "r.json"}
			if tc.json {
				args = append([]string{"--json"}, args...)
			}
			res := h.run(args...)
			if res.code != tc.wantCode {
				t.Errorf("exit code = %d, want %d\nstderr: %s", res.code, tc.wantCode, res.stderr)
			}
			if got := addedLines(before, h.read("pin.lock")); !slices.Equal(got, tc.wantAdded) {
				t.Errorf("added = %q, want %q", got, tc.wantAdded)
			}
			if tc.wantCode == 2 {
				listed := res.stderr
				if tc.json {
					listed = res.stdout
				}
				for _, f := range []report.Finding{a, b, s} {
					if !strings.Contains(listed, f.ID) {
						t.Errorf("output does not list %s:\n%s", f.ID, listed)
					}
				}
			}
		})
	}
}

func TestApproveJSONResult(t *testing.T) {
	h := newHarness(t)
	h.lock(recorded)
	a, s := finding(t, lineA), finding(t, lineS)
	h.reportFile("r.json", a, s)
	res := h.run("--json", "approve", "r.json", "--all")
	var got struct {
		Schema           string
		Added            []struct{ ID, Line string }
		SkippedSensitive []struct{ ID, Line string } `json:"skipped_sensitive"`
	}
	if err := json.Unmarshal([]byte(res.stdout), &got); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, res.stdout)
	}
	if res.code != 0 || res.stderr != "" || got.Schema != "pin-approve/0" || len(got.Added) != 1 || got.Added[0].ID != a.ID || len(got.SkippedSensitive) != 1 || got.SkippedSensitive[0].ID != s.ID {
		t.Errorf("exit code %d, stderr %q, result %+v", res.code, res.stderr, got)
	}
}

func TestApproveWritesOnlyTheGivenLock(t *testing.T) {
	h := newHarness(t)
	h.lock(recorded)
	h.write("other.lock", header+recorded+"\n")
	before := h.read("pin.lock")
	elsewhere := h.path("elsewhere.lock")
	rep := report.Report{Schema: report.Schema, Mode: "audit", Lock: elsewhere, Outcome: "findings", Reasons: []string{}, Findings: []report.Finding{finding(t, lineA)}}
	h.rawReport("r.json", rep)
	if res := h.run("approve", "r.json", "--all", "--lock", "other.lock"); res.code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", res.code, res.stderr)
	}
	if h.exists("elsewhere.lock") || h.read("pin.lock") != before || !strings.Contains(h.read("other.lock"), lineA) {
		t.Errorf("approve wrote outside --lock: %v", h.entries())
	}
}

func TestApproveNeedsAValidLock(t *testing.T) {
	testcases := []struct {
		name     string
		lockText string
		wantText string
	}{
		{"missing", "", "no lock at pin.lock"},
		{"invalid", "garbage\n", "invalid lock pin.lock"},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			if tc.lockText != "" {
				h.write("pin.lock", tc.lockText)
			}
			h.reportFile("r.json", finding(t, lineA))
			res := h.run("approve", "r.json", "--all")
			if res.code != 125 || !strings.Contains(res.stderr, tc.wantText) || !strings.Contains(res.stderr, "run: pin ") {
				t.Errorf("exit code %d, stderr %q", res.code, res.stderr)
			}
		})
	}
}

func TestApproveRejectsHostileReports(t *testing.T) {
	good := finding(t, lineA)
	mutate := func(f func(*report.Finding)) report.Report {
		bad := good
		f(&bad)
		return report.Report{Schema: report.Schema, Mode: "audit", Lock: "pin.lock", Outcome: "findings", Reasons: []string{}, Findings: []report.Finding{good, bad}}
	}
	other := finding(t, lineB)
	wildcard := finding(t, "! (unattributed) - write ~/** by node")
	slash := finding(t, "! (unattributed) - write /** by node")
	host := finding(t, "! (unattributed) - connect *:443 by node")
	anySub := finding(t, "(unattributed) - start git:* by node")
	evil := "evil"
	// A sensitive target whose marking was dropped is not a lock line at all.
	unmarked := finding(t, lineS)
	unmarked.Line = strings.TrimPrefix(unmarked.Line, "! ")
	unmarked.Sensitive = false

	raw := func(s string) string { return s }
	validJSON := func() string {
		data, _ := json.Marshal(report.Report{Schema: report.Schema, Mode: "audit", Findings: []report.Finding{good}})
		return string(data)
	}
	testcases := []struct {
		name string
		body string
	}{
		{"unknown field", strings.Replace(validJSON(), `"mode"`, `"extra":1,"mode"`, 1)},
		{"unknown finding field", strings.Replace(validJSON(), `"id"`, `"extra":1,"id"`, 1)},
		{"wrong schema", strings.Replace(validJSON(), "pin-report/0", "pin-report/1", 1)},
		{"record report", strings.Replace(validJSON(), `"audit"`, `"record"`, 1)},
		{"trailing data", validJSON() + "{}"},
		{"not json", raw("pin-report/0")},
		{"empty", raw("")},
		{"forged home wildcard", marshal(t, reportOf(wildcard))},
		{"forged root wildcard", marshal(t, reportOf(slash))},
		{"forged host wildcard", marshal(t, reportOf(host))},
		{"forged any subcommand", marshal(t, reportOf(anySub))},
		{"uppercase subcommand", marshal(t, mutate(func(f *report.Finding) { f.Line = "(unattributed) - start git:Diff by node"; f.Category = "process" }))},
		{"dotted subcommand", marshal(t, mutate(func(f *report.Finding) { f.Line = "(unattributed) - start git:a.b by node"; f.Category = "process" }))},
		{"dropped sensitive marking", marshal(t, reportOf(unmarked))},
		{"id of another line", marshal(t, mutate(func(f *report.Finding) { f.ID = other.ID }))},
		{"second line smuggled", marshal(t, mutate(func(f *report.Finding) { f.Line += "\n" + lineB }))},
		{"header as line", marshal(t, mutate(func(f *report.Finding) { f.Line = "pin-lock 2 observed=network" }))},
		{"comment smuggled", marshal(t, mutate(func(f *report.Finding) { f.Line += " # note" }))},
		{"line is not canonical", marshal(t, mutate(func(f *report.Finding) { f.Line = strings.Replace(f.Line, "node", `\x6eode`, 1) }))},
		{"package disagrees with the line", marshal(t, mutate(func(f *report.Finding) { f.Package = &evil }))},
		{"chain disagrees with the line", marshal(t, mutate(func(f *report.Finding) { f.Chain = []string{"sh", "node"} }))},
		{"category disagrees with the line", marshal(t, mutate(func(f *report.Finding) { f.Category = "file" }))},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.lock(recorded)
			before := h.read("pin.lock")
			h.write("r.json", tc.body)
			res := h.run("approve", "r.json", "--all", "--include-sensitive")
			if res.code != 2 || h.read("pin.lock") != before || !strings.Contains(res.stderr, "report rejected") || !strings.Contains(res.stderr, "run: pin audit --report r.json") {
				t.Errorf("exit code %d, stderr %q, lock changed %v", res.code, res.stderr, h.read("pin.lock") != before)
			}
		})
	}
}

func reportOf(f ...report.Finding) report.Report {
	return report.Report{Schema: report.Schema, Mode: "audit", Lock: "pin.lock", Outcome: "findings", Reasons: []string{}, Findings: f}
}

func marshal(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestApproveRejectsAMissingReport(t *testing.T) {
	h := newHarness(t)
	h.lock(recorded)
	_, err := os.Open(filepath.Join(t.TempDir(), "nope.json"))
	var pe *fs.PathError
	if !errors.As(err, &pe) {
		t.Fatalf("open of a missing file: %v", err)
	}
	want := "report rejected: cannot read it: " + pe.Err.Error()
	if res := h.run("approve", "nope.json", "--all"); res.code != 2 || !strings.Contains(res.stderr, want) {
		t.Errorf("exit code %d, stderr %q", res.code, res.stderr)
	}
}

func TestApproveClosesTheAuditLoop(t *testing.T) {
	h := newHarness(t)
	h.lock(recorded)
	dir := h.pkgDir("esbuild")
	h.engine.res = engine.Result{Coverage: full}
	h.engine.events = []event.Event{
		attributed(connect("telemetry.example.net", 443, sh, node), "esbuild", "postinstall", dir),
		fileEvent(event.Write, h.ws+"/dist/app.js", node),
		fileEvent(event.Read, h.home+"/.npmrc", node),
	}
	if res := h.run("audit", "--fail-on-findings", "--report", "r.json", "npm", "ci"); res.code != 78 {
		t.Fatalf("audit exit code = %d, stderr: %s", res.code, res.stderr)
	}
	rep := h.report("r.json")
	for _, f := range rep.Findings {
		if f.Sensitive {
			continue
		}
		args := strings.Fields(f.Approve)
		if args[0] != "pin" {
			t.Fatalf("approve command = %q", f.Approve)
		}
		if res := h.run(args[1:]...); res.code != 0 {
			t.Fatalf("%q exit code = %d, stderr: %s", f.Approve, res.code, res.stderr)
		}
	}
	res := h.run("audit", "--fail-on-findings", "--report", "r2.json", "npm", "ci")
	if rep := h.report("r2.json"); res.code != 78 || len(rep.Findings) != 1 || !rep.Findings[0].Sensitive {
		t.Errorf("after approving the plain findings: exit code %d, findings %+v", res.code, rep.Findings)
	}
}
