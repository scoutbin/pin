package report

import (
	"fmt"
	"io"
	"strings"
)

// CommentMarker is the first line of the comment body, which finds the
// comment again on the next run.
const CommentMarker = "<!-- scoutbin/pin -->"

const (
	maxCommentBytes = 60000
	commentFooter   = 128 // room kept for the line naming omitted changes
)

type commentSection struct {
	title   string
	rows    []string
	changes bool
}

// Comment renders r as the body of a sticky pull request comment: what the
// run did differently from the lock. It stays under maxCommentBytes by
// dropping whole rows. Every value is escaped like the job summary.
func Comment(w io.Writer, r Report) {
	was := make(map[string]string, len(r.Updated))
	for _, u := range r.Updated {
		was[u.ID] = u.Was
	}
	var added, updated, removed, reasons []string
	for _, f := range r.Findings {
		if old, ok := was[f.ID]; ok {
			updated = append(updated, fmt.Sprintf("- was %s<br>now %s\n", code(old), code(f.Line)))
		} else {
			added = append(added, "- "+code(f.Line)+"\n")
		}
	}
	for _, l := range r.Removed {
		removed = append(removed, "- "+code(l)+"\n")
	}
	for _, reason := range r.Reasons {
		reasons = append(reasons, "- "+text(reason)+"\n")
	}

	var b strings.Builder
	b.WriteString(CommentMarker + "\n## pin: behaviour changes\n\n")
	if n := len(added) + len(updated) + len(removed); n == 0 {
		fmt.Fprintf(&b, "No behaviour changes compared with %s.\n", code(r.Lock))
	} else {
		fmt.Fprintf(&b, "Compared with %s: %d new, %d updated, %d removed.\n", code(r.Lock), len(added), len(updated), len(removed))
	}
	if len(r.Findings) > 0 && r.Next != "" {
		fmt.Fprintf(&b, "\nTo accept the new and updated behaviour, run %s.\n", code(r.Next))
	}

	omitted := 0
	cut := false
	for _, s := range []commentSection{
		{"New", added, true}, {"Updated", updated, true}, {"Removed", removed, true},
		{"Removals not fully judged", reasons, false},
	} {
		wrote := false
		for _, row := range s.rows {
			head := ""
			if !wrote {
				head = fmt.Sprintf("\n### %s (%d)\n\n", s.title, len(s.rows))
			}
			if cut || b.Len()+len(head)+len(row) > maxCommentBytes-commentFooter {
				cut = true
				if s.changes {
					omitted++
				}
				continue
			}
			b.WriteString(head + row)
			wrote = true
		}
	}
	if omitted > 0 {
		fmt.Fprintf(&b, "\n%d more changes are in the report.\n", omitted)
	}
	io.WriteString(w, b.String())
}
