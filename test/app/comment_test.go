package app_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/scoutbin/pin/internal/engine"
	"github.com/scoutbin/pin/internal/event"
	"github.com/scoutbin/pin/internal/report"
)

func TestAuditComment(t *testing.T) {
	const (
		registry  = "(unattributed) - connect registry.npmjs.org:443 by node"
		oldHost   = "(unattributed) - connect old.example.net:443 by node"
		cache     = "(unattributed) - write ~/.cache/** by node"
		telemetry = "esbuild postinstall connect telemetry.example.net:443 by sh>curl"
		updated   = "esbuild2 postinstall connect telemetry.example.net:443 by sh>curl"
	)
	var (
		sensitive = "! (unattributed) - read ~/" + rc + " by node"
		current   = connect("registry.npmjs.org", 443, node)
	)
	curl := func(h *harness) event.Event {
		return attributed(connect("telemetry.example.net", 443, sh, "/usr/bin/curl"), "esbuild2", "postinstall", h.pkgDir("esbuild2"))
	}
	incomplete := engine.Result{Coverage: event.Coverage{File: true, Process: true}}

	testcases := []struct {
		name        string
		lock        []string
		observed    string
		events      func(h *harness) []event.Event
		res         engine.Result
		wantFound   []string
		wantUpdated []report.Update
		wantRemoved []string
		wantBody    []string
		wantNotBody []string
	}{
		{
			name:      "new behaviour",
			lock:      []string{registry},
			events:    func(*harness) []event.Event { return []event.Event{current, connect("evil.example.net", 443, node)} },
			wantFound: []string{"(unattributed) - connect evil.example.net:443 by node"},
			wantBody:  []string{"1 new, 0 updated, 0 removed", "### New (1)"}, wantNotBody: []string{"### Updated", "### Removed"},
		},
		{
			name:        "removed behaviour, sensitive first",
			lock:        []string{registry, oldHost, sensitive},
			events:      func(*harness) []event.Event { return []event.Event{current} },
			wantRemoved: []string{sensitive, oldHost},
			wantBody:    []string{"0 new, 0 updated, 2 removed", "### Removed (2)"}, wantNotBody: []string{"### New", "not fully judged"},
		},
		{
			name: "a glob that matched is not removed",
			lock: []string{registry, cache},
			events: func(h *harness) []event.Event {
				return []event.Event{current, fileEvent(event.Write, h.home+"/.cache/a/b", node)}
			},
			wantBody: []string{"No behaviour changes compared with"},
		},
		{
			name:        "a glob that did not match is removed",
			lock:        []string{registry, cache},
			events:      func(*harness) []event.Event { return []event.Event{current} },
			wantRemoved: []string{cache},
			wantBody:    []string{"### Removed (1)"},
		},
		{
			name:        "removals are not judged when coverage is incomplete",
			lock:        []string{registry, oldHost},
			events:      func(*harness) []event.Event { return nil },
			res:         incomplete,
			wantBody:    []string{"No behaviour changes", "### Removals not fully judged (1)", "network not observed"},
			wantNotBody: []string{"### Removed"},
		},
		{
			name:        "categories the lock does not observe are not judged",
			lock:        []string{registry, oldHost},
			observed:    "network",
			events:      func(*harness) []event.Event { return []event.Event{current} },
			wantRemoved: []string{oldHost},
			wantBody:    []string{"### Removed (1)", "process is not observed by the lock", "### Removals not fully judged (2)"},
		},
		{
			name:        "another package at the same target updates the entry",
			lock:        []string{registry, telemetry},
			events:      func(h *harness) []event.Event { return []event.Event{current, curl(h)} },
			wantFound:   []string{updated},
			wantUpdated: []report.Update{{Was: telemetry}},
			wantBody:    []string{"0 new, 1 updated, 0 removed", "### Updated (1)", "was <code>esbuild postinstall", "now <code>esbuild2 postinstall"},
			wantNotBody: []string{"### New", "### Removed"},
		},
		{
			name: "one of each",
			lock: []string{registry, oldHost, telemetry},
			events: func(h *harness) []event.Event {
				return []event.Event{current, fileEvent(event.Read, h.home+"/"+rc, node), curl(h)}
			},
			wantFound:   []string{sensitive, updated},
			wantUpdated: []report.Update{{Was: telemetry}},
			wantRemoved: []string{oldHost},
			wantBody:    []string{"1 new, 1 updated, 1 removed", "### New (1)", "### Updated (1)", "### Removed (1)", "pin approve r&#46;json"},
		},
		{
			name:     "nothing changed",
			lock:     []string{registry},
			events:   func(*harness) []event.Event { return []event.Event{current} },
			wantBody: []string{"No behaviour changes compared with"}, wantNotBody: []string{"###", "pin approve"},
		},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			observed := tc.observed
			if observed == "" {
				observed = "network,process,file"
			}
			h.write("pin.lock", "pin-lock 2 observed="+observed+"\n"+strings.Join(append(tc.lock, ""), "\n"))
			h.engine.events, h.engine.res = tc.events(h), tc.res
			if h.engine.res.Coverage == (event.Coverage{}) {
				h.engine.res.Coverage = full
			}
			if res := h.run("audit", "--report", "r.json", "--comment", "c.md", "npm", "test"); res.code != 0 {
				t.Fatalf("exit code %d, stderr: %s", res.code, res.stderr)
			}
			rep, body := h.report("r.json"), h.read("c.md")
			var found []string
			for _, f := range rep.Findings {
				found = append(found, f.Line)
			}
			slices.Sort(found)
			slices.Sort(tc.wantFound)
			if !slices.Equal(found, tc.wantFound) {
				t.Errorf("findings = %q, want %q", found, tc.wantFound)
			}
			var was []report.Update
			for _, u := range rep.Updated {
				was = append(was, report.Update{Was: u.Was})
			}
			if !slices.Equal(was, tc.wantUpdated) {
				t.Errorf("updated = %+v, want %+v", was, tc.wantUpdated)
			}
			if !slices.Equal(rep.Removed, tc.wantRemoved) {
				t.Errorf("removed = %q, want %q", rep.Removed, tc.wantRemoved)
			}
			if !strings.HasPrefix(body, report.CommentMarker+"\n") {
				t.Errorf("line 1 is not the marker:\n%s", body)
			}
			for _, w := range tc.wantBody {
				if !strings.Contains(body, w) {
					t.Errorf("comment lacks %q:\n%s", w, body)
				}
			}
			for _, w := range tc.wantNotBody {
				if strings.Contains(body, w) {
					t.Errorf("comment holds %q:\n%s", w, body)
				}
			}
		})
	}
}

func TestCommentFollowsTheGate(t *testing.T) {
	h := newHarness(t)
	h.lock(recorded)
	h.engine.events = []event.Event{connect("evil.example.net", 443, node)}
	if res := h.run("audit", "--fail-on-findings", "--comment", "c.md", "npm", "test"); res.code != 78 {
		t.Fatalf("exit code = %d", res.code)
	}
	if body := h.read("c.md"); !strings.Contains(body, "1 new") || !strings.Contains(body, "pin record") {
		t.Errorf("comment = %q", body)
	}
}

func TestCommentWriteFailure(t *testing.T) {
	h := newHarness(t)
	h.lock(recorded)
	res := h.run("audit", "--comment", "missing/c.md", "npm", "test")
	if res.code != 125 || !strings.Contains(res.stderr, "cannot write the comment") || !strings.HasSuffix(res.stderr, "run: pin audit npm test\n") {
		t.Errorf("exit code %d, stderr %q", res.code, res.stderr)
	}
}

func TestCommentSkippedOnError(t *testing.T) {
	h := newHarness(t)
	if res := h.run("audit", "--comment", "c.md", "npm", "test"); res.code != 125 || h.exists("c.md") {
		t.Errorf("exit code %d, comment written %v", res.code, h.exists("c.md"))
	}
}

func TestCommentOnlyOnAudit(t *testing.T) {
	for _, mode := range []string{"record", "enforce"} {
		t.Run(mode, func(t *testing.T) {
			h := newHarness(t)
			h.lock(recorded)
			if res := h.run(mode, "--comment", "c.md", "npm", "test"); res.code != 2 || h.engine.calls != 0 {
				t.Errorf("exit code = %d", res.code)
			}
		})
	}
}
