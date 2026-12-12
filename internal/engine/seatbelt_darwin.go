package engine

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/scoutbin/pin/internal/event"
)

// maxReportsPerSecond is the highest report rate measured to arrive without
// loss. The kernel drops reports silently above it.
const maxReportsPerSecond = 5000

// profile returns the Seatbelt profile that allows everything and makes the
// kernel log process, file-write and sensitive file-read operations.
// sensitive holds regular expressions over canonical paths.
func profile(sensitive []string) string {
	var b strings.Builder
	b.WriteString("(version 1)\n(allow default)\n")
	b.WriteString("(allow process-exec* (with report))\n(allow process-fork (with report))\n")
	b.WriteString("(allow file-write* (with report))\n")
	// Every process opens it while starting, so reporting it only adds volume.
	b.WriteString("(allow file-write-data (literal \"/dev/dtracehelper\"))\n")
	for _, re := range sensitive {
		fmt.Fprintf(&b, "(allow file-read-data (regex #\"%s\") (with report))\n", re)
	}
	return b.String()
}

// markerProfile reports reads of the files under dir, which carry the
// start and end markers of a run.
func markerProfile(dir string) string {
	return fmt.Sprintf("(version 1)\n(allow default)\n(allow file-read-data (subpath %q) (with report))\n", dir)
}

// sensitiveRegexes turns the held sensitive file targets into regular
// expressions over canonical paths. Targets under "~" and "." are rooted at
// home and workdir. Symlinks in the literal prefix are resolved because the
// kernel reports canonical paths.
func sensitiveRegexes(targets []string, home, workdir string) ([]string, error) {
	var out []string
	for _, t := range targets {
		var abs string
		switch {
		case strings.HasPrefix(t, "~/"):
			abs = home + t[1:]
		case strings.HasPrefix(t, "./"):
			abs = workdir + t[1:]
		default:
			abs = t
		}
		re, err := globRegex(canonicalPrefix(abs))
		if err != nil {
			return nil, err
		}
		out = append(out, re)
	}
	return out, nil
}

// canonicalPrefix resolves symlinks in the directories before the first glob
// segment of p.
func canonicalPrefix(p string) string {
	segs := strings.Split(p, "/")
	n := len(segs)
	for i, s := range segs {
		if strings.Contains(s, "*") {
			n = i
			break
		}
	}
	dir := strings.Join(segs[:max(n-1, 0)], "/")
	if real, err := filepath.EvalSymlinks(dir); err == nil && dir != "" {
		segs[0] = ""
		return real + "/" + strings.Join(segs[max(n-1, 0):], "/")
	}
	return p
}

func globRegex(p string) (string, error) {
	if strings.ContainsAny(p, "\"\\") {
		return "", fmt.Errorf("engine: path %q cannot be placed in a profile", p)
	}
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(p); i++ {
		switch {
		case strings.HasPrefix(p[i:], "**"):
			b.WriteString(".*")
			i++
		case p[i] == '*':
			b.WriteString("[^/]*")
		default:
			b.WriteString(regexp.QuoteMeta(string(p[i])))
		}
	}
	b.WriteString("$")
	return b.String(), nil
}

// report is one allowed operation of the kernel's sandbox log.
type report struct {
	pid  int
	op   string
	path string
	sec  string // timestamp truncated to the second
	// ambiguous marks a message that splits into process and operation in more
	// than one way, which a process name or path can cause on purpose.
	ambiguous bool
}

type logLine struct {
	EventType    string `json:"eventType"`
	EventMessage string `json:"eventMessage"`
	Timestamp    string `json:"timestamp"`
}

const sandboxPrefix = "Sandbox: "

// parseReport reads one ndjson line of `log stream`. lost is set for a
// message the system dropped. ok is false for lines that are not a first
// report; merged duplicates repeat an operation already seen.
func parseReport(line []byte) (r report, lost, ok bool) {
	var l logLine
	if json.Unmarshal(line, &l) != nil {
		return r, false, false
	}
	if l.EventType == "lossEvent" {
		return r, true, false
	}
	rest, found := strings.CutPrefix(l.EventMessage, sandboxPrefix)
	if !found {
		return r, false, false
	}
	r, n := splitReport(rest)
	if n == 0 {
		return report{}, false, false
	}
	if n > 1 {
		return report{ambiguous: true}, false, false
	}
	r.sec = l.Timestamp[:min(len(l.Timestamp), 19)]
	return r, false, true
}

// splitReport splits `name(pid) allow op path`. The name and the path are
// chosen by the program, so only a pid in parentheses followed by " allow "
// and a reportable operation counts as the separator. n is the number of
// such splits; r is only meaningful for n == 1.
func splitReport(msg string) (r report, n int) {
	const sep = " allow "
	for off := 0; ; {
		i := strings.Index(msg[off:], sep)
		if i < 0 {
			return r, n
		}
		i += off
		off = i + 1
		who, what := msg[:i], msg[i+len(sep):]
		open := strings.LastIndexByte(who, '(')
		if open < 0 || !strings.HasSuffix(who, ")") {
			continue
		}
		digits := who[open+1 : len(who)-1]
		pid, err := strconv.Atoi(digits)
		op, path, _ := strings.Cut(what, " ")
		if err != nil || digits[0] < '0' || digits[0] > '9' || !reportable(op) {
			continue
		}
		r.pid, r.op, r.path = pid, op, path
		n++
	}
}

// reportable says whether op is one the profile makes the kernel report.
func reportable(op string) bool {
	return op == "file-read-data" || op == "process-fork" ||
		strings.HasPrefix(op, "file-write") || strings.HasPrefix(op, "process-exec")
}

// proc is a process of the tree. A forked process that has not executed yet
// runs its parent's program, so its chain is its parent's.
type proc struct {
	anc   []string // programs from the command down to the parent
	exe   string
	execd bool
}

func (p *proc) chain() []string {
	if !p.execd {
		return p.anc
	}
	return append(append(make([]string, 0, len(p.anc)+1), p.anc...), p.exe)
}

// tree follows the processes of the sandboxed command. The log names the
// acting pid but not the child of a fork, so a new pid is attributed to its
// parent through the kernel when it is still alive, and otherwise to the
// oldest fork not yet claimed.
type tree struct {
	root    int
	procs   map[int]*proc
	forks   []int
	parent  func(pid int) (ppid int, ok bool)
	started bool // the command's own first exec has been seen
}

func newTree(parent func(int) (int, bool)) *tree {
	return &tree{procs: map[int]*proc{}, parent: parent}
}

func (t *tree) claimFork(parent int) {
	for i, p := range t.forks {
		if p == parent {
			t.forks = append(t.forks[:i], t.forks[i+1:]...)
			return
		}
	}
}

// lookup returns the process for pid, adopting it when it descends from the
// tree.
func (t *tree) lookup(pid int) *proc {
	if p := t.procs[pid]; p != nil {
		return p
	}
	if pid == t.root {
		p := &proc{}
		t.procs[pid] = p
		return p
	}
	var parentPid int
	if ppid, ok := t.parent(pid); ok && ppid > 1 {
		if t.procs[ppid] == nil {
			return nil
		}
		parentPid = ppid
		t.claimFork(ppid)
	} else if len(t.forks) > 0 {
		parentPid, t.forks = t.forks[0], t.forks[1:]
	} else {
		return nil
	}
	par := t.procs[parentPid]
	if par == nil {
		return nil
	}
	p := &proc{anc: par.chain()}
	t.procs[pid] = p
	return p
}

// apply feeds one report and returns the event it stands for, if any.
func (t *tree) apply(r report) (event.Event, bool) {
	if r.op == "process-fork" {
		if t.procs[r.pid] != nil {
			t.forks = append(t.forks, r.pid)
		}
		return event.Event{}, false
	}
	p := t.lookup(r.pid)
	if p == nil {
		return event.Event{}, false
	}
	switch r.op {
	case "process-exec*":
		first := r.pid == t.root && !t.started
		t.started = t.started || r.pid == t.root
		chain := p.chain()
		p.exe, p.execd = r.path, true
		if first {
			return event.Event{}, false
		}
		return event.Event{Action: event.Start, Path: r.path, Chain: chain}, true
	case "file-write-create", "file-write-data", "file-write*":
		return event.Event{Action: event.Write, Path: r.path, Chain: p.chain()}, true
	case "file-write-unlink":
		return event.Event{Action: event.Delete, Path: r.path, Chain: p.chain()}, true
	case "file-read-data":
		return event.Event{Action: event.Read, Path: r.path, Chain: p.chain()}, true
	}
	return event.Event{}, false
}

func kernelParent(pid int) (int, bool) {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || k.Proc.P_pid != int32(pid) {
		return 0, false
	}
	return int(k.Eproc.Ppid), true
}

func alive(pid int) bool { return unix.Kill(pid, 0) == nil }

// running lists the programs of tree processes that are still alive.
func (t *tree) running(root int32) []string {
	var out []string
	for pid, p := range t.procs {
		if pid != int(root) && p.execd && alive(pid) {
			out = append(out, p.exe)
		}
	}
	return out
}
