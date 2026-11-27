package report

import (
	"fmt"
	"io"
	"strings"
)

const maxSummaryRows = 200

// Markdown renders r as a GitHub job summary. Every value is entity-escaped
// so none can start markup, a link, HTML or a table break.
func Markdown(w io.Writer, r Report) {
	var b strings.Builder
	fmt.Fprintf(&b, "## pin %s: %s\n\n", text(r.Mode), text(r.Outcome))
	fmt.Fprintf(&b, "Lock %s, exit code %d.\n\n", code(r.Lock), r.ExitCode)
	for _, reason := range r.Reasons {
		fmt.Fprintf(&b, "- %s\n", text(reason))
	}
	if len(r.Reasons) > 0 {
		b.WriteString("\n")
	}
	if len(r.Findings) > 0 {
		fmt.Fprintf(&b, "%d findings, %d sensitive.\n\n", len(r.Findings), count(r))
		b.WriteString("| Sensitive | Category | Package | Phase | Chain | Entry |\n| --- | --- | --- | --- | --- | --- |\n")
		for i, f := range r.Findings {
			if i == maxSummaryRows {
				break
			}
			mark := ""
			if f.Sensitive {
				mark = "yes"
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n",
				mark, text(f.Category), code(orNone(f.Package, "(unattributed)")), code(orNone(f.Phase, "-")),
				code(strings.Join(f.Chain, ">")), code(f.Line))
		}
		if len(r.Findings) > maxSummaryRows {
			fmt.Fprintf(&b, "\n%d more findings are in the report.\n", len(r.Findings)-maxSummaryRows)
		}
	}
	io.WriteString(w, b.String())
}

func orNone(s *string, none string) string {
	if s == nil {
		return none
	}
	return *s
}

// text escapes every ASCII character that is neither a letter, a digit nor a
// space as a numeric entity.
func text(s string) string {
	var b strings.Builder
	for _, c := range Safe(s) {
		if c < 0x80 && !(c == ' ' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			fmt.Fprintf(&b, "&#%d;", c)
			continue
		}
		b.WriteRune(c)
	}
	return b.String()
}

// code returns s in a code element with every markdown and HTML character
// escaped, which also keeps a pipe from ending its table cell.
func code(s string) string { return "<code>" + text(s) + "</code>" }
