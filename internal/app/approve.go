package app

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/scoutbin/pin/internal/lock"
	"github.com/scoutbin/pin/internal/report"
	"github.com/scoutbin/spine/cli"
)

const (
	maxReportBytes = 16 << 20
	approveSchema  = "pin-approve/0"
)

type candidate struct {
	finding report.Finding
	entry   lock.Entry
}

type item struct {
	ID   string `json:"id"`
	Line string `json:"line"`
}

type approveResult struct {
	Schema           string `json:"schema"`
	Lock             string `json:"lock"`
	Added            []item `json:"added"`
	SkippedCovered   []item `json:"skipped_covered"`
	SkippedSensitive []item `json:"skipped_sensitive"`
	Pending          []item `json:"pending,omitempty"`
}

func (a *app) approve(c *cli.Context) error {
	reportPath, lockPath, jsonOut := c.Arg("report"), c.String("lock"), c.Bool("json")
	includeSensitive := c.Bool("include-sensitive")
	all, pkgs, ids := c.Bool("all"), splitList(c.String("package")), splitList(c.String("finding"))
	pick := report.Shell("pin", "approve", reportPath, "--lock", lockPath)
	selected := all || len(pkgs) > 0 || len(ids) > 0
	if all && (len(pkgs) > 0 || len(ids) > 0) {
		return a.bail(2, "--all cannot be combined with --package or --finding", pick+" --all")
	}

	cands, err := readCandidates(reportPath)
	if err != nil {
		return a.bail(2, "report rejected: "+report.Safe(err.Error()), "pin audit --report "+report.Shell(reportPath)+" <command...>")
	}
	for _, id := range ids {
		if !slices.ContainsFunc(cands, func(k candidate) bool { return k.finding.ID == id }) {
			return a.bail(2, "no finding "+report.Safe(id)+" in the report", pick)
		}
	}
	for _, p := range pkgs {
		if !slices.ContainsFunc(cands, func(k candidate) bool { return k.entry.Package == p }) {
			return a.bail(2, "no finding for package "+report.Safe(p)+" in the report", pick)
		}
	}
	if !includeSensitive {
		for _, k := range cands {
			if k.entry.Sensitive && slices.Contains(ids, k.finding.ID) {
				return a.bail(2, "finding "+k.finding.ID+" is sensitive", pick+" --finding "+k.finding.ID+" --include-sensitive")
			}
		}
	}

	data, err := os.ReadFile(lockPath)
	if errors.Is(err, fs.ErrNotExist) {
		return a.bail(125, "no lock at "+report.Safe(lockPath), "pin record --lock "+report.Shell(lockPath)+" <command...>")
	}
	var lk *lock.Lock
	if err == nil {
		lk, err = lock.Parse(bytes.NewReader(data))
	}
	if err != nil {
		return a.bail(125, "invalid lock "+report.Safe(lockPath)+": "+report.Safe(err.Error())+"; fix it, then rerun", pick)
	}

	res := approveResult{Schema: approveSchema, Lock: lockPath, Added: []item{}, SkippedCovered: []item{}, SkippedSensitive: []item{}}
	var offered []candidate
	for _, k := range cands {
		if selected && !all && !slices.Contains(ids, k.finding.ID) && !slices.Contains(pkgs, k.entry.Package) {
			continue
		}
		it := item{k.finding.ID, lock.Line(k.entry)}
		switch {
		case lk.Covers(k.entry):
			res.SkippedCovered = append(res.SkippedCovered, it)
		case k.entry.Sensitive && !includeSensitive:
			res.SkippedSensitive = append(res.SkippedSensitive, it)
		default:
			offered = append(offered, k)
		}
	}

	chosen := offered
	if !selected {
		if !a.deps.Interactive || jsonOut {
			for _, k := range cands {
				if !lk.Covers(k.entry) {
					res.Pending = append(res.Pending, item{k.finding.ID, lock.Line(k.entry)})
				}
			}
			return a.pending(res, jsonOut, pick)
		}
		chosen = a.prompt(offered)
	}

	for _, k := range chosen {
		if lk.Add(k.entry) {
			res.Added = append(res.Added, item{k.finding.ID, lock.Line(k.entry)})
		}
	}
	if len(res.Added) > 0 {
		if err := writeFile(lockPath, lk.Bytes()); err != nil {
			return a.bail(125, "cannot write the lock: "+report.Safe(err.Error()), pick)
		}
	}
	return a.approved(res, jsonOut, includeSensitive)
}

// readCandidates decodes the report as hostile input. One finding that does
// not hold up rejects the report.
func readCandidates(path string) ([]candidate, error) {
	f, err := os.Open(path)
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			err = pe.Err
		}
		return nil, fmt.Errorf("cannot read it: %w", err)
	}
	defer f.Close()
	rep, err := report.Decode(io.LimitReader(f, maxReportBytes))
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []candidate
	for i, f := range rep.Findings {
		e, err := verify(f)
		if err != nil {
			return nil, fmt.Errorf("finding %d: %w", i+1, err)
		}
		if !seen[f.ID] {
			seen[f.ID] = true
			out = append(out, candidate{f, e})
		}
	}
	return out, nil
}

// verify makes the lock parser the only judge of a finding's line, then
// checks that the report's own fields describe that line.
func verify(f report.Finding) (lock.Entry, error) {
	var zero lock.Entry
	if strings.ContainsAny(f.Line, "\r\n") {
		return zero, errors.New("line spans several lines")
	}
	l, err := lock.Parse(strings.NewReader(fmt.Sprintf("pin-lock %d observed=network,process,file\n%s\n", lock.CurrentVersion, f.Line)))
	if err != nil {
		return zero, errors.New("line is not a valid lock entry")
	}
	if len(l.Entries) != 1 {
		return zero, errors.New("line is not one lock entry")
	}
	e := l.Entries[0]
	switch {
	case e.Comment != "" || lock.Line(e) != f.Line:
		return zero, errors.New("line is not canonical")
	case lock.ID(e) != f.ID:
		return zero, errors.New("id does not match the line")
	case !lock.ApprovableTarget(e):
		return zero, errors.New("target is not a literal or a built-in collapse")
	case f.Category != string(e.Action.Category()) || !samePackage(f, e) || !slices.Equal(f.Chain, e.Chain):
		return zero, errors.New("fields do not describe the line")
	}
	return e, nil
}

func samePackage(f report.Finding, e lock.Entry) bool {
	if e.Package == lock.Unattributed {
		return f.Package == nil && f.Phase == nil
	}
	if f.Package == nil || *f.Package != e.Package {
		return false
	}
	if e.Phase == lock.NoPhase {
		return f.Phase == nil
	}
	return f.Phase != nil && *f.Phase == e.Phase
}

func (a *app) prompt(offered []candidate) []candidate {
	in := bufio.NewReader(a.deps.Stdin)
	var chosen []candidate
	for _, k := range offered {
		fmt.Fprintf(a.env.Stderr, "%s  %s\nadd to the lock? [y/N] ", k.finding.ID, lock.Line(k.entry))
		answer, err := in.ReadString('\n')
		if strings.EqualFold(strings.TrimSpace(answer), "y") || strings.EqualFold(strings.TrimSpace(answer), "yes") {
			chosen = append(chosen, k)
		}
		if err != nil {
			break
		}
	}
	return chosen
}

func (a *app) pending(res approveResult, jsonOut bool, pick string) error {
	if jsonOut {
		writeJSON(a.env.Stdout, res)
	} else {
		for _, it := range res.Pending {
			fmt.Fprintf(a.env.Stderr, "%s  %s\n", it.ID, it.Line)
		}
	}
	return a.bail(2, "no selection: choose findings with --all, --package or --finding", pick+" --all")
}

func (a *app) approved(res approveResult, jsonOut, includeSensitive bool) error {
	if jsonOut {
		return writeJSON(a.env.Stdout, res)
	}
	for _, it := range res.Added {
		fmt.Fprintf(a.env.Stderr, "added  %s  %s\n", it.ID, it.Line)
	}
	if n := len(res.SkippedCovered); n > 0 {
		fmt.Fprintf(a.env.Stderr, "skipped %d findings already covered by the lock\n", n)
	}
	for _, it := range res.SkippedSensitive {
		fmt.Fprintf(a.env.Stderr, "not added (sensitive)  %s  %s\n", it.ID, it.Line)
	}
	fmt.Fprintf(a.env.Stderr, "pin approve: %d added to %s\n", len(res.Added), report.Safe(res.Lock))
	if len(res.SkippedSensitive) > 0 {
		fmt.Fprintf(a.env.Stderr, "run: %s\n", report.Shell("pin", "approve", "<report>", "--lock", res.Lock, "--include-sensitive"))
	}
	return nil
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}
