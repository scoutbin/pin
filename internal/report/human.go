package report

import (
	"fmt"
	"io"
	"strings"
)

const maxHumanLines = 200

type painter struct{ color bool }

func (p painter) paint(code, s string) string {
	if !p.color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (p painter) outcome(r Report) string {
	code := "32"
	switch r.Outcome {
	case Findings, Blocked, Error:
		code = "31"
	case Incomplete:
		code = "33"
	}
	return p.paint(code, r.Outcome)
}

// Human renders r for a terminal: sensitive findings first, one line per
// finding, then the outcome and the next command.
func Human(w io.Writer, r Report, color bool) {
	p := painter{color}
	var b strings.Builder
	if r.Outcome == Error {
		fmt.Fprintf(&b, "%s %s\n", p.paint("1;31", "error:"), Safe(strings.Join(r.Reasons, "; ")))
	} else {
		for i, f := range r.Findings {
			if i == maxHumanLines {
				fmt.Fprintf(&b, "... %d more findings in the report\n", len(r.Findings)-i)
				break
			}
			line := fmt.Sprintf("%s  %s", Safe(f.ID), Safe(f.Line))
			if f.Sensitive {
				line = p.paint("1;31", line)
			}
			fmt.Fprintln(&b, line)
		}
		lines(&b, "added", r.Added)
		lines(&b, "stale", r.Stale)
		for _, reason := range r.Reasons {
			fmt.Fprintf(&b, "%s %s\n", p.paint("33", "reason:"), Safe(reason))
		}
		for _, n := range r.Notes {
			fmt.Fprintf(&b, "note: %s\n", Safe(n))
		}
		detail := ""
		if n := len(r.Findings); n > 0 {
			detail = fmt.Sprintf(": %d findings, %d sensitive", n, count(r))
		}
		fmt.Fprintf(&b, "pin %s: %s%s (exit %d, lock %s)\n", r.Mode, p.outcome(r), detail, r.ExitCode, Safe(r.Lock))
	}
	if r.Next != "" {
		fmt.Fprintf(&b, "run: %s\n", r.Next)
	}
	io.WriteString(w, b.String())
}

func lines(b *strings.Builder, label string, items []string) {
	for i, s := range items {
		if i == maxHumanLines {
			fmt.Fprintf(b, "... %d more %s\n", len(items)-i, label)
			return
		}
		fmt.Fprintf(b, "%s  %s\n", label, Safe(s))
	}
}
