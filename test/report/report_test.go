package report_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/scoutbin/pin/internal/report"
)

const hostile = "a|b`c<img src=x onerror=1>[l](http://x)\n# h\x1b[31m\u202e"

func TestDecode(t *testing.T) {
	const ok = `{"schema":"pin-report/0","mode":"audit","lock":"pin.lock","outcome":"findings","reasons":[],"exit_code":0,"findings":[]}`
	testcases := []struct {
		name    string
		in      string
		wantErr bool
	}{
		{"audit", ok, false},
		{"enforce", strings.Replace(ok, "audit", "enforce", 1), false},
		{"record mode", strings.Replace(ok, "audit", "record", 1), true},
		{"other schema", strings.Replace(ok, "/0", "/1", 1), true},
		{"unknown field", strings.Replace(ok, `"mode"`, `"x":1,"mode"`, 1), true},
		{"trailing object", ok + ok, true},
		{"trailing garbage", ok + " x", true},
		{"trailing whitespace", ok + "\n\n", false},
		{"array", "[" + ok + "]", true},
		{"empty", "", true},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := report.Decode(strings.NewReader(tc.in))
			if (err != nil) != tc.wantErr {
				t.Errorf("err = %v, want error %v", err, tc.wantErr)
			}
		})
	}
}

func TestJSONRoundTripsOneObject(t *testing.T) {
	pkg := "a<b>&"
	in := report.Report{Schema: report.Schema, Mode: "audit", Lock: "pin.lock", Outcome: report.Findings, Reasons: []string{}, Findings: []report.Finding{{ID: "1", Line: "x <y>", Package: &pkg, Chain: []string{"sh"}}}}
	var buf bytes.Buffer
	if err := report.JSON(&buf, in); err != nil {
		t.Fatal(err)
	}
	if out := buf.String(); strings.Count(out, "\n") != 1 || strings.Contains(out, `\u003c`) {
		t.Errorf("output = %q", out)
	}
	got, err := report.Decode(&buf)
	if err != nil || got.Findings[0].Line != "x <y>" || *got.Findings[0].Package != pkg {
		t.Errorf("round trip: %+v, %v", got, err)
	}
}

func TestSafe(t *testing.T) {
	testcases := []struct{ name, in, want string }{
		{"plain", "node ./a b", "node ./a b"},
		{"unicode", "dép\u00f4t", "dép\u00f4t"},
		{"escape", "\x1b[31m", `\x1b[31m`},
		{"newline", "a\nb", `a\nb`},
		{"bidi override", "a\u202eb", `a\u202eb`},
		{"invalid utf8", "a\xffb", `a\xffb`},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			if got := report.Safe(tc.in); got != tc.want {
				t.Errorf("Safe(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestShell(t *testing.T) {
	testcases := []struct {
		name string
		in   []string
		want string
	}{
		{"plain words", []string{"pin", "approve", "r.json", "--finding", "ab12"}, "pin approve r.json --finding ab12"},
		{"space", []string{"a b"}, "'a b'"},
		{"quote", []string{"it's"}, `'it'\''s'`},
		{"metacharacters", []string{"$(x);`y`"}, "'$(x);`y`'"},
		{"empty", []string{""}, "''"},
		{"newline", []string{"a\nb"}, `$'a\nb'`},
		{"control quote", []string{"a'\x1b"}, `$'a\x27\x1b'`},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			if got := report.Shell(tc.in...); got != tc.want {
				t.Errorf("Shell = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSortedBySensitivity(t *testing.T) {
	in := []report.Finding{{ID: "a"}, {ID: "b", Sensitive: true}, {ID: "c"}, {ID: "d", Sensitive: true}}
	var ids []string
	for _, f := range report.SortedBySensitivity(in) {
		ids = append(ids, f.ID)
	}
	if got := strings.Join(ids, ""); got != "bdac" || in[0].ID != "a" {
		t.Errorf("order = %q, input first = %q", got, in[0].ID)
	}
}

func TestHuman(t *testing.T) {
	r := report.Report{Mode: "audit", Lock: "pin.lock", Outcome: report.Findings, ExitCode: 78, Next: "pin approve r.json",
		Reasons: []string{"why\x1b[2J"}, Notes: []string{"n\x07"},
		Findings: []report.Finding{{ID: "s1", Line: "! x", Sensitive: true}, {ID: "p1", Line: "y\x1b[2J"}}}
	testcases := []struct {
		name    string
		color   bool
		want    []string
		wantNot []string
	}{
		{"plain", false, []string{"s1  ! x\n", "p1  y\\x1b[2J\n", "reason: why\\x1b[2J", "note: n\\a", "2 findings, 1 sensitive", "(exit 78, lock pin.lock)", "run: pin approve r.json\n"}, []string{"\x1b", "\x07"}},
		{"colour", true, []string{"\x1b[1;31ms1  ! x\x1b[0m", "p1  y\\x1b[2J\n", "\x1b[31mfindings\x1b[0m"}, []string{"\x1b[2J"}},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			report.Human(&buf, r, tc.color)
			out := buf.String()
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("output lacks %q:\n%q", w, out)
				}
			}
			for _, w := range tc.wantNot {
				if strings.Contains(out, w) {
					t.Errorf("output holds %q:\n%q", w, out)
				}
			}
		})
	}
}

func TestHumanError(t *testing.T) {
	var buf bytes.Buffer
	report.Human(&buf, report.Report{Mode: "audit", Outcome: report.Error, Reasons: []string{"a", "b\x1b"}, Next: "pin audit x"}, false)
	if got, want := buf.String(), "error: a; b\\x1b\nrun: pin audit x\n"; got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
}

func TestHumanCapsLongLists(t *testing.T) {
	r := report.Report{Mode: "audit", Outcome: report.Findings}
	for range 250 {
		r.Findings = append(r.Findings, report.Finding{ID: "x", Line: "l"})
	}
	var buf bytes.Buffer
	report.Human(&buf, r, false)
	if out := buf.String(); strings.Count(out, "x  l\n") != 200 || !strings.Contains(out, "... 50 more findings") {
		t.Errorf("output has %d finding lines", strings.Count(out, "x  l\n"))
	}
}

func TestMarkdownEscapesHostileValues(t *testing.T) {
	pkg := hostile
	r := report.Report{Mode: hostile, Lock: hostile, Outcome: hostile, Reasons: []string{hostile},
		Findings: []report.Finding{{Category: hostile, Line: hostile, Package: &pkg, Phase: &pkg, Chain: []string{hostile, hostile}, Sensitive: true}}}
	var buf bytes.Buffer
	report.Markdown(&buf, r)
	out := buf.String()
	for _, bad := range []string{"<img", "`", "[l]", "\x1b", "\u202e", "](", "\n# h"} {
		if strings.Contains(out, bad) {
			t.Errorf("summary holds %q:\n%s", bad, out)
		}
	}
	var row string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "| yes ") {
			row = l
		}
	}
	if row == "" || strings.Count(row, "|") != 7 {
		t.Errorf("row = %q, want 7 pipes", row)
	}
	if got := strings.Count(out, "<code>"); got != strings.Count(out, "</code>") || got != 5 {
		t.Errorf("code elements: %d", got)
	}
}

func TestMarkdownLayout(t *testing.T) {
	testcases := []struct {
		name     string
		findings int
		want     []string
		wantNot  []string
	}{
		{"no findings", 0, []string{"## pin audit: clean", "exit code 0"}, []string{"| Sensitive"}},
		{"findings", 2, []string{"2 findings, 0 sensitive.", "| Sensitive | Category"}, []string{"more findings"}},
		{"capped", 205, []string{"205 findings", "5 more findings are in the report"}, nil},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			r := report.Report{Mode: "audit", Lock: "pin.lock", Outcome: report.Clean}
			for range tc.findings {
				r.Findings = append(r.Findings, report.Finding{Category: "network", Line: "l"})
			}
			var buf bytes.Buffer
			report.Markdown(&buf, r)
			out := buf.String()
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("summary lacks %q:\n%s", w, out)
				}
			}
			for _, w := range tc.wantNot {
				if strings.Contains(out, w) {
					t.Errorf("summary holds %q", w)
				}
			}
			if rows := strings.Count(out, "| network |"); rows != min(tc.findings, 200) {
				t.Errorf("rows = %d", rows)
			}
		})
	}
}
