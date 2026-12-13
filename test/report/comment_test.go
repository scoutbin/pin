package report_test

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/scoutbin/pin/internal/report"
)

func TestCommentEscapesHostileValues(t *testing.T) {
	r := report.Report{
		Lock: hostile, Next: hostile, Reasons: []string{hostile},
		Findings: []report.Finding{{ID: "a", Line: hostile}, {ID: "b", Line: hostile}},
		Removed:  []string{hostile},
		Updated:  []report.Update{{ID: "b", Was: hostile}},
	}
	var buf bytes.Buffer
	report.Comment(&buf, r)
	out := buf.String()
	for _, bad := range []string{"<img", "`", "[l]", "\x1b", "\u202e", "](", "\n# h"} {
		if strings.Contains(out, bad) {
			t.Errorf("comment holds %q:\n%s", bad, out)
		}
	}
	if got := strings.Count(out, "<code>"); got != strings.Count(out, "</code>") || got != 6 {
		t.Errorf("code elements = %d\n%s", got, out)
	}
	if strings.Count(out, "<!--") != 1 {
		t.Errorf("comment holds markup beyond the marker:\n%s", out)
	}
}

func TestCommentCapsItsSize(t *testing.T) {
	r := report.Report{Lock: "pin.lock", Reasons: []string{"network not observed"}}
	for i := range 3000 {
		r.Findings = append(r.Findings, report.Finding{ID: fmt.Sprint("f", i), Line: strings.Repeat("x", 100)})
		r.Removed = append(r.Removed, strings.Repeat("y", 100))
	}
	var buf bytes.Buffer
	report.Comment(&buf, r)
	out := buf.String()
	shown := strings.Count(out, "<code>xxx") + strings.Count(out, "<code>yyy")
	if len(out) > 60000 || !strings.HasPrefix(out, report.CommentMarker+"\n") {
		t.Errorf("size = %d", len(out))
	}
	if want := fmt.Sprintf("\n%d more changes are in the report.\n", 6000-shown); shown == 6000 || !strings.HasSuffix(out, want) {
		t.Errorf("shown %d rows, ending %q", shown, out[len(out)-60:])
	}
	if strings.Contains(out, "### Removed") {
		t.Errorf("a section started after the cap was reached")
	}
}
