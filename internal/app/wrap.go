package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/scoutbin/pin/internal/engine"
	"github.com/scoutbin/pin/internal/event"
	"github.com/scoutbin/pin/internal/lock"
	"github.com/scoutbin/pin/internal/normalize"
	"github.com/scoutbin/pin/internal/pkgs"
	"github.com/scoutbin/pin/internal/report"
	"github.com/scoutbin/spine/cli"
)

const (
	modeRecord  = "record"
	modeAudit   = "audit"
	modeEnforce = "enforce"

	defaultReport = "pin-report.json"
	maxNamed      = 5
)

// session is one wrapped run: the lock read before launch and what the
// events add up to.
type session struct {
	*app
	mode, lockRel, reportPath string
	commentPath               string
	argv                      []string
	failOnFindings, prune     bool
	jsonOut, color            bool

	nctx     normalize.Context
	lk       *lock.Lock
	orig     []byte
	found    []lock.Entry
	seen     map[string]bool
	hit      []bool // audit: lock entries that covered an event
	added    []lock.Entry
	unusable int
}

func (a *app) wrap(mode string, c *cli.Context) error {
	s := &session{
		app: a, mode: mode, argv: c.Args(), lockRel: c.String("lock"), reportPath: c.String("report"),
		jsonOut: c.Bool("json"), seen: map[string]bool{},
	}
	s.color = a.env.Detect(s.jsonOut, c.Bool("no-color")).Color
	switch mode {
	case modeRecord:
		s.prune = c.Bool("prune")
	case modeAudit:
		s.failOnFindings = c.Bool("fail-on-findings")
		s.commentPath = c.String("comment")
	}
	if len(s.argv) == 0 {
		return &cli.UsageError{Kind: cli.MissingArgs, Msg: "missing command\nrun: " + s.pinCmd(mode, nil) + " <command...>"}
	}
	return s.run()
}

// pinCmd is the pin command line that runs mode on s.argv.
func (s *session) pinCmd(mode string, flags []string) string {
	args := []string{"pin", mode}
	if s.lockRel != defaultLock {
		args = append(args, "--lock", s.lockRel)
	}
	args = append(args, flags...)
	if len(s.argv) > 0 && strings.HasPrefix(s.argv[0], "-") {
		args = append(args, "--")
	}
	return report.Shell(append(args, s.argv...)...)
}

func (s *session) run() error {
	cwd, err := os.Getwd()
	if err != nil {
		return s.fail(125, "cannot read the working directory: "+report.Safe(err.Error()), s.pinCmd(s.mode, nil))
	}
	lockAbs, err := filepath.Abs(s.lockRel)
	if err != nil {
		return s.fail(125, "cannot resolve the lock path: "+report.Safe(err.Error()), s.pinCmd(s.mode, nil))
	}
	if rel, err := filepath.Rel(cwd, lockAbs); err == nil {
		s.lockRel = filepath.ToSlash(rel)
	}
	if info, err := os.Stat(filepath.Dir(lockAbs)); err != nil || !info.IsDir() {
		return s.fail(125, "the lock's directory does not exist: "+report.Safe(filepath.Dir(s.lockRel)), s.pinCmd(s.mode, nil))
	}
	s.nctx = newContext(filepath.Dir(lockAbs))

	if failed := s.load(lockAbs); failed != nil {
		return failed
	}
	if s.mode == modeAudit {
		s.hit = make([]bool, len(s.lk.Entries))
	}
	cfg := engine.Config{Argv: s.argv, Env: os.Environ(), Dir: cwd, OnEvent: s.onEvent, SensitiveFiles: lock.SensitiveFileTargets()}
	if s.mode == modeEnforce {
		if missing := unobserved(s.lk); len(missing) > 0 {
			return s.fail(125, "the lock does not observe "+strings.Join(missing, ", "), s.pinCmd(modeRecord, nil))
		}
		cfg.Check = s.allowed
		cfg.Bound = s.bound()
	}
	res, err := s.deps.Run(context.Background(), cfg)
	if err != nil {
		return s.engineError(err)
	}
	if s.mode == modeRecord {
		return s.recorded(res, lockAbs)
	}
	return s.compared(res)
}

func (s *session) load(lockAbs string) error {
	data, err := os.ReadFile(lockAbs)
	switch {
	case errors.Is(err, fs.ErrNotExist) && s.mode == modeRecord:
		s.lk = lock.New(nil)
		return nil
	case errors.Is(err, fs.ErrNotExist):
		return s.fail(125, "no lock at "+report.Safe(s.lockRel), s.pinCmd(modeRecord, nil))
	case err != nil:
		return s.fail(125, "cannot read the lock: "+report.Safe(err.Error()), s.pinCmd(s.mode, nil))
	}
	if s.lk, err = lock.Parse(bytes.NewReader(data)); err != nil {
		return s.fail(125, fmt.Sprintf("invalid lock %s: %s; fix it, then rerun", report.Safe(s.lockRel), report.Safe(err.Error())), s.pinCmd(s.mode, nil))
	}
	s.orig = data
	return nil
}

func (s *session) engineError(err error) error {
	switch {
	case errors.Is(err, engine.ErrUnsupported):
		return s.fail(125, "unsupported platform: pin wraps commands on Linux (amd64, arm64) and, experimentally, macOS", s.pinCmd(s.mode, nil))
	case errors.Is(err, engine.ErrNotFound):
		return s.fail(127, "command not found: "+report.Safe(s.argv[0]), s.pinCmd(s.mode, nil))
	case errors.Is(err, engine.ErrNotExecutable):
		return s.fail(126, "command not executable: "+report.Safe(s.argv[0]), s.pinCmd(s.mode, nil))
	case errors.Is(err, engine.ErrLandlock):
		return s.fail(125, "Landlock is unavailable (enforce needs ABI 4, Linux 6.7 or newer)", s.pinCmd(modeAudit, nil))
	case errors.Is(err, engine.ErrBound):
		return s.fail(125, report.Safe(err.Error()), s.pinCmd(modeAudit, nil))
	}
	return s.fail(125, report.Safe(err.Error()), s.pinCmd(s.mode, nil))
}

func newContext(workspace string) normalize.Context {
	home, _ := os.UserHomeDir()
	return normalize.Context{Workspace: realPath(workspace), Home: realPath(home), Tmp: realPath(os.TempDir())}
}

func realPath(p string) string {
	if p == "" {
		return ""
	}
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return filepath.ToSlash(real)
	}
	return filepath.ToSlash(filepath.Clean(p))
}

func unobserved(l *lock.Lock) []string {
	var out []string
	for _, c := range event.Categories {
		if !slices.Contains(l.Observed, c) {
			out = append(out, string(c))
		}
	}
	return out
}

// judge normalises ev. Events pin does not record (omitted paths, reads that
// are not sensitive) are not relevant.
func (s *session) judge(ev event.Event) (e lock.Entry, relevant, covered bool) {
	literal, ok := s.nctx.Literal(ev)
	if !ok {
		return e, false, false
	}
	e, _ = s.nctx.Entry(ev)
	if e.Action == event.Read && !e.Sensitive {
		return e, false, false
	}
	if s.hit == nil {
		return e, true, s.lk.Covers(literal) || s.lk.Covers(e)
	}
	byLiteral, byEntry := s.lk.Mark(literal, s.hit), s.lk.Mark(e, s.hit)
	return e, true, byLiteral || byEntry
}

// allowed is the enforce check. A UDP connect to a TCP-listed destination is
// allowed, because resolvers probe destinations with UDP connects when
// sorting addresses.
func (s *session) allowed(ev event.Event) bool {
	if _, relevant, covered := s.judge(ev); !relevant || covered {
		return true
	}
	if ev.Action == event.Connect && ev.Proto == "udp" {
		ev.Proto = "tcp"
		_, _, covered := s.judge(ev)
		return covered
	}
	return false
}

func (s *session) onEvent(ev event.Event) {
	if s.mode == modeEnforce && s.allowed(ev) {
		return
	}
	e, relevant, covered := s.judge(ev)
	if !relevant || covered {
		return
	}
	if s.mode == modeRecord {
		if s.lk.Add(e) {
			s.added = append(s.added, e)
		} else {
			s.unusable++
		}
		return
	}
	if id := lock.ID(e); !s.seen[id] {
		s.seen[id] = true
		s.found = append(s.found, e)
	}
}

// bound is the Landlock bound of the lock: each write prefix and the lock's
// TCP ports. The engine decides how far a missing prefix may widen.
func (s *session) bound() *engine.Bound {
	var writes []string
	seen := map[string]bool{}
	for _, p := range lock.WritePrefixes(s.lk) {
		abs := s.nctx.Resolve(p)
		if abs == "" {
			continue
		}
		if abs = realPath(abs); !seen[abs] {
			seen[abs] = true
			writes = append(writes, abs)
		}
	}
	ports, anyPort := lock.Ports(s.lk)
	roots := []string{s.nctx.Workspace, s.nctx.Home, s.nctx.Tmp}
	return &engine.Bound{Writes: writes, Roots: roots, TCPPorts: ports, AnyPort: anyPort}
}

func runReasons(res engine.Result) []string {
	var out []string
	for _, c := range []struct {
		name string
		ok   bool
	}{{"network", res.Coverage.Network}, {"process", res.Coverage.Process}, {"file", res.Coverage.File}} {
		if !c.ok {
			out = append(out, c.name+" not observed")
		}
	}
	if res.Lost > 0 {
		out = append(out, fmt.Sprintf("%d events lost", res.Lost))
	}
	if res.Interrupted {
		out = append(out, "interrupted")
	}
	if n := len(res.Leftover); n > 0 {
		named := make([]string, 0, maxNamed)
		for _, l := range res.Leftover[:min(n, maxNamed)] {
			named = append(named, report.Safe(l))
		}
		more := ""
		if n > maxNamed {
			more = fmt.Sprintf(" and %d more", n-maxNamed)
		}
		out = append(out, fmt.Sprintf("%d leftover processes killed: %s%s", n, strings.Join(named, ", "), more))
	}
	for _, n := range res.Notes {
		out = append(out, report.Safe(n))
	}
	return out
}

func (s *session) compared(res engine.Result) error {
	reasons := runReasons(res)
	trusted := len(reasons) == 0
	if s.mode == modeAudit {
		for _, c := range unobserved(s.lk) {
			reasons = append(reasons, c+" is not observed by the lock and was not compared")
		}
	}
	rep := report.Report{Mode: s.mode, Findings: s.findings(), Reasons: reasons, ExitCode: res.ExitCode}
	if s.mode == modeAudit {
		rep.Removed, rep.Updated = s.diff(rep.Findings, trusted)
	}
	switch {
	case s.mode == modeEnforce && len(rep.Findings) > 0:
		rep.Outcome, rep.ExitCode = report.Blocked, 77
	case len(rep.Findings) > 0:
		rep.Outcome = report.Findings
		if s.failOnFindings {
			rep.ExitCode = 78
		}
	case len(reasons) > 0:
		rep.Outcome = report.Incomplete
		if s.failOnFindings {
			rep.ExitCode = 79
		}
	default:
		rep.Outcome = report.Clean
	}
	switch {
	case len(rep.Findings) > 0 && s.reportPath != "":
		rep.Next = report.Shell("pin", "approve", s.reportPath, "--lock", s.lockRel)
	case len(rep.Findings) > 0 || len(unobserved(s.lk)) > 0:
		rep.Next = s.pinCmd(modeRecord, nil)
	}
	return s.finish(rep)
}

func (s *session) findings() []report.Finding {
	reportArg := s.reportPath
	if reportArg == "" {
		reportArg = defaultReport
	}
	out := make([]report.Finding, 0, len(s.found))
	sorted := slices.Clone(s.found)
	lock.SortEntries(sorted)
	for _, e := range sorted {
		f := report.Finding{
			ID: lock.ID(e), Line: lock.Line(e), Category: string(e.Action.Category()),
			Sensitive: lock.Sensitive(e), Chain: e.Chain,
		}
		if e.Package != lock.Unattributed {
			pkg := e.Package
			f.Package = &pkg
			if e.Phase != lock.NoPhase {
				phase := e.Phase
				f.Phase = &phase
			}
		}
		f.Approve = report.Shell("pin", "approve", reportArg, "--lock", s.lockRel, "--finding", f.ID)
		out = append(out, f)
	}
	return report.SortedBySensitivity(out)
}

// diff finds what the lock holds that the run did not do. A removed entry
// needs a run whose coverage can be trusted and a category the lock observes.
// A finding that does the same on the same target as such an entry is an
// update of it, not new and not a removal.
func (s *session) diff(findings []report.Finding, trusted bool) (removed []string, updated []report.Update) {
	if !trusted {
		return nil, nil
	}
	var gone []lock.Entry
	for i, e := range s.lk.Entries {
		if !s.hit[i] && slices.Contains(s.lk.Observed, e.Action.Category()) {
			gone = append(gone, e)
		}
	}
	found := slices.Clone(s.found)
	lock.SortEntries(found)
	was := map[string]string{}
	for _, e := range found {
		if i := slices.IndexFunc(gone, func(g lock.Entry) bool { return lock.SameSubject(e, g) }); i >= 0 {
			was[lock.ID(e)] = lock.Line(gone[i])
			gone = slices.Delete(gone, i, i+1)
		}
	}
	for _, f := range findings {
		if line, ok := was[f.ID]; ok {
			updated = append(updated, report.Update{ID: f.ID, Was: line})
		}
	}
	for _, sensitive := range []bool{true, false} {
		for _, e := range gone {
			if lock.Sensitive(e) == sensitive {
				removed = append(removed, lock.Line(e))
			}
		}
	}
	return removed, updated
}

func (s *session) recorded(res engine.Result, lockAbs string) error {
	reasons := runReasons(res)
	if res.ExitCode != 0 {
		reasons = append(reasons, fmt.Sprintf("command exited with code %d", res.ExitCode))
	}
	if s.unusable > 0 {
		reasons = append(reasons, fmt.Sprintf("%d events could not be turned into lock entries", s.unusable))
	}
	rep := report.Report{Mode: s.mode, ExitCode: res.ExitCode, Findings: []report.Finding{}}

	installed, err := pkgs.Installed(s.nctx.Workspace)
	switch {
	case err != nil:
		rep.Notes = append(rep.Notes, "staleness not judged: "+report.Safe(err.Error()))
	default:
		for _, e := range s.lk.Stale(installed) {
			rep.Stale = append(rep.Stale, lock.Line(e))
		}
		if len(rep.Stale) > 0 && !s.prune {
			rep.Notes = append(rep.Notes, "stale entries are kept; remove them with --prune")
			rep.Next = s.pinCmd(modeRecord, []string{"--prune"})
		}
	}

	if len(reasons) > 0 {
		rep.Outcome = report.Incomplete
		rep.Reasons = append(reasons, "lock not written")
		rep.ExitCode = 79
		rep.Next = s.pinCmd(modeRecord, pruneFlag(s.prune))
		if s.prune {
			rep.Notes = append(rep.Notes, "nothing was pruned")
		}
		return s.finish(rep)
	}

	if s.prune && installed != nil {
		if gone := s.lk.Prune(installed); len(gone) > 0 {
			rep.Notes = append(rep.Notes, fmt.Sprintf("pruned %d stale entries", len(gone)))
		}
	}
	s.lk.Observed = event.Categories
	if out := s.lk.Bytes(); !bytes.Equal(out, s.orig) {
		if err := writeFile(lockAbs, out); err != nil {
			return s.fail(125, "cannot write the lock: "+report.Safe(err.Error()), s.pinCmd(modeRecord, pruneFlag(s.prune)))
		}
	}
	for _, e := range s.added {
		rep.Added = append(rep.Added, lock.Line(e))
	}
	rep.Outcome = report.Clean
	return s.finish(rep)
}

func pruneFlag(prune bool) []string {
	if prune {
		return []string{"--prune"}
	}
	return nil
}

func (s *session) fail(code int, reason, next string) error {
	return s.finish(report.Report{Mode: s.mode, Outcome: report.Error, Reasons: []string{reason}, ExitCode: code, Next: next})
}

// finish writes the report file, the comment file, the job summary and the stderr output, in
// that order, and returns the exit code.
func (s *session) finish(rep report.Report) error {
	rep.Schema, rep.Lock = report.Schema, s.lockRel
	var comment bytes.Buffer
	if s.commentPath != "" && rep.Outcome != report.Error {
		report.Comment(&comment, rep)
	}
	if rep.Reasons == nil {
		rep.Reasons = []string{}
	}
	if rep.Findings == nil {
		rep.Findings = []report.Finding{}
	}
	if s.reportPath != "" {
		var buf bytes.Buffer
		err := report.JSON(&buf, rep)
		if err == nil {
			err = writeFile(s.reportPath, buf.Bytes())
		}
		s.writeFailed(&rep, "report", err)
	}
	if comment.Len() > 0 {
		s.writeFailed(&rep, "comment", writeFile(s.commentPath, comment.Bytes()))
	}
	if path, ok := s.env.LookupEnv("GITHUB_STEP_SUMMARY"); ok && path != "" {
		if err := appendSummary(path, rep); err != nil {
			rep.Notes = append(rep.Notes, "cannot write the job summary: "+report.Safe(err.Error()))
		}
	}
	if s.jsonOut {
		report.JSON(s.env.Stderr, rep)
	} else {
		report.Human(s.env.Stderr, rep, s.color)
	}
	if rep.ExitCode == 0 {
		return nil
	}
	return &cli.ExitError{Code: rep.ExitCode}
}

// writeFailed turns a failed output write into an error report.
func (s *session) writeFailed(rep *report.Report, what string, err error) {
	if err == nil {
		return
	}
	rep.Outcome, rep.ExitCode = report.Error, 125
	rep.Reasons = append(rep.Reasons, "cannot write the "+what+": "+report.Safe(err.Error()))
	rep.Next = s.pinCmd(s.mode, nil)
}

func appendSummary(path string, rep report.Report) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	report.Markdown(&buf, rep)
	buf.WriteString("\n")
	_, err = f.Write(buf.Bytes())
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
