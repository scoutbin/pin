// Package report holds the pin report: its JSON form, the human rendering and
// the markdown job summary. Every string that reaches a terminal or a summary
// passes through Safe or the markdown escapes.
package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const Schema = "pin-report/0"

const (
	Clean      = "clean"
	Findings   = "findings"
	Blocked    = "blocked"
	Incomplete = "incomplete"
	Error      = "error"
)

type Finding struct {
	ID        string   `json:"id"`
	Line      string   `json:"line"`
	Category  string   `json:"category"`
	Sensitive bool     `json:"sensitive"`
	Package   *string  `json:"package"`
	Phase     *string  `json:"phase"`
	Chain     []string `json:"chain"`
	Approve   string   `json:"approve"`
}

// Update pairs a finding with the lock line it replaces.
type Update struct {
	ID  string `json:"id"`
	Was string `json:"was"`
}

// Report is the outcome of one wrapped run. Added and Stale are lock lines
// of a record run, Notes are remarks that do not change the outcome. Removed
// are the lock lines an audit did not see, Updated the findings that replace
// a lock line; an updated finding is still in Findings.
type Report struct {
	Schema   string    `json:"schema"`
	Mode     string    `json:"mode"`
	Lock     string    `json:"lock"`
	Outcome  string    `json:"outcome"`
	Reasons  []string  `json:"reasons"`
	ExitCode int       `json:"exit_code"`
	Next     string    `json:"next,omitempty"`
	Findings []Finding `json:"findings"`
	Added    []string  `json:"added,omitempty"`
	Stale    []string  `json:"stale,omitempty"`
	Removed  []string  `json:"removed,omitempty"`
	Updated  []Update  `json:"updated,omitempty"`
	Notes    []string  `json:"notes,omitempty"`
}

// JSON writes r as one compact JSON object and a newline.
func JSON(w io.Writer, r Report) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(r)
}

// Decode reads a report strictly: one JSON object, no unknown fields, the
// known schema and an audit or enforce mode.
func Decode(r io.Reader) (Report, error) {
	var rep Report
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return Report{}, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Report{}, errors.New("data after the report object")
	}
	if rep.Schema != Schema {
		return Report{}, fmt.Errorf("unsupported schema %q", Safe(rep.Schema))
	}
	if rep.Mode != "audit" && rep.Mode != "enforce" {
		return Report{}, fmt.Errorf("mode %q has no findings to approve", Safe(rep.Mode))
	}
	return rep, nil
}

// Safe returns s with every character that could drive a terminal escaped.
func Safe(s string) string {
	if utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return s
	}
	q := strconv.Quote(s)
	return q[1 : len(q)-1]
}

var plainWord = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

func shellWord(a string) string {
	switch {
	case plainWord.MatchString(a):
		return a
	case Safe(a) != a:
		q := strconv.Quote(a)
		return "$'" + strings.ReplaceAll(q[1:len(q)-1], "'", `\x27`) + "'"
	}
	return "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
}

// Shell joins args into one POSIX shell command line.
func Shell(args ...string) string {
	words := make([]string, len(args))
	for i, a := range args {
		words[i] = shellWord(a)
	}
	return strings.Join(words, " ")
}

// SortedBySensitivity moves sensitive findings first and keeps the order
// within each group.
func SortedBySensitivity(f []Finding) []Finding {
	out := make([]Finding, 0, len(f))
	for _, want := range []bool{true, false} {
		for _, x := range f {
			if x.Sensitive == want {
				out = append(out, x)
			}
		}
	}
	return out
}

func count(r Report) (sensitive int) {
	for _, f := range r.Findings {
		if f.Sensitive {
			sensitive++
		}
	}
	return sensitive
}
