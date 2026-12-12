//go:build linux && (amd64 || arm64)

package engine

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

const maxAncestors = 64

type attribution struct {
	pkg, phase, dir string
	root            int // index in the full chain where the package's script root starts
}

// proc is what pin knows about one process. A forked process that has not
// executed yet shares its parent's chain, so it is not listed twice.
type proc struct {
	tgid  int
	start uint64
	anc   []string // programs of the ancestors, top-level command first
	exe   string
	execd bool
	stale bool // an exec was granted, so exe must be read again
	top   bool // the shim, which has not yet executed the command
	// sealed marks a process whose lineage back to the command is unknown, so
	// its environment cannot be trusted to name a package.
	sealed bool
	attr   *attribution
}

type procTable struct {
	mu        sync.Mutex
	m         map[int]*proc
	top       int
	workspace string
	rootName  string
}

func newProcTable(top int, workspace string) *procTable {
	pt := &procTable{m: map[int]*proc{}, top: top, workspace: workspace}
	var pkg struct{ Name string }
	if b, err := os.ReadFile(filepath.Join(workspace, "package.json")); err == nil && json.Unmarshal(b, &pkg) == nil {
		pt.rootName = pkg.Name
	}
	return pt
}

func readExe(tgid int) string {
	p, err := os.Readlink("/proc/" + strconv.Itoa(tgid) + "/exe")
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(p, " (deleted)")
}

// get returns the entry for t, learning it and its ancestors from /proc on
// first sight. A recycled pid is told apart by its start time.
func (pt *procTable) get(t task, depth int) *proc {
	if p := pt.m[t.tgid]; p != nil && p.start == t.start {
		return p
	}
	p := &proc{tgid: t.tgid, start: t.start, exe: readExe(t.tgid)}
	var parent *proc
	if t.tgid != pt.top {
		parent = pt.parentOf(t.ppid, depth)
	}
	switch {
	case t.tgid == pt.top:
		p.top, p.execd = true, true
	case parent != nil:
		pt.refresh(parent)
		p.anc, p.attr, p.sealed = parent.anc, parent.attr, parent.sealed
		if p.exe == "" {
			p.exe = parent.exe
		}
	default:
		p.execd, p.sealed = true, true
	}
	pt.m[t.tgid] = p
	return p
}

func (pt *procTable) parentOf(ppid, depth int) *proc {
	if p := pt.m[ppid]; p != nil {
		return p
	}
	if ppid <= 1 || ppid == os.Getpid() || depth >= maxAncestors {
		return nil
	}
	st, err := readStat(ppid)
	if err != nil {
		return nil
	}
	return pt.get(task{tid: ppid, tgid: ppid, ppid: st.ppid, start: st.start}, depth+1)
}

func (pt *procTable) refresh(p *proc) {
	if !p.stale {
		return
	}
	if e := readExe(p.tgid); e != "" {
		p.exe = e
	}
	p.stale = false
}

func (pt *procTable) chain(p *proc) []string {
	full := append(append(make([]string, 0, len(p.anc)+1), p.anc...), p.exe)
	if p.attr != nil {
		full = full[min(p.attr.root, len(full)-1):]
	}
	return full
}

// view returns the chain and attribution of the process of t.
func (pt *procTable) view(t task) ([]string, *attribution) {
	pt.mu.Lock()
	defer pt.mu.Unlock()
	p := pt.get(t, 0)
	pt.refresh(p)
	return pt.chain(p), p.attr
}

// firstExec reports whether t is the shim, which has not yet executed the
// command. Its exec is not an event. The exec only counts as done once
// execDone is called, because the kernel re-notifies an exec that a signal
// interrupted.
func (pt *procTable) firstExec(t task) bool {
	pt.mu.Lock()
	defer pt.mu.Unlock()
	return t.tgid == pt.top && pt.get(t, 0).top
}

func (pt *procTable) execDone(t task) {
	pt.mu.Lock()
	defer pt.mu.Unlock()
	if p := pt.get(t, 0); p.top {
		p.top, p.stale = false, true
	}
}

// commitExec records a granted exec. A new attribution applies only to a
// process that has none, and starts its chain at the new program.
func (pt *procTable) commitExec(t task, attr *attribution) {
	pt.mu.Lock()
	defer pt.mu.Unlock()
	p := pt.get(t, 0)
	pt.refresh(p)
	if !p.execd {
		p.anc = append(p.anc[:len(p.anc):len(p.anc)], p.exe)
		p.execd = true
	}
	p.stale = true
	if attr != nil && p.attr == nil && !p.sealed {
		a := *attr
		a.root = len(p.anc)
		p.attr = &a
	}
}

// candidate decides the attribution of an exec from the environment it passes
// and the working directory. Both must agree on the package.
func (pt *procTable) candidate(c *call, envp uint64) *attribution {
	pt.mu.Lock()
	sealed := pt.get(c.t, 0).sealed
	pt.mu.Unlock()
	if sealed {
		return nil
	}
	name, phase := execEnv(int(c.n.Pid), envp)
	if name == "" || phase == "" {
		return nil
	}
	cwd, err := os.Readlink("/proc/" + strconv.Itoa(c.t.tid) + "/cwd")
	if err != nil {
		return nil
	}
	if (cwd == pt.workspace && name == pt.rootName) || inPackageDir(cwd, name) {
		return &attribution{pkg: name, phase: phase, dir: cwd}
	}
	return nil
}

// memWindow caches the rest of a page of another process, so reading
// consecutive pointers or packed strings costs one call per page. A page that
// starts readable is readable to its end, so reading ahead never faults.
type memWindow struct {
	pid  int
	base uint64
	n    int
	buf  [4096]byte
}

// at returns the cached bytes from addr to the end of its page, reading them
// first when addr is not cached.
func (w *memWindow) at(addr uint64) ([]byte, error) {
	if addr >= w.base && addr-w.base < uint64(w.n) {
		return w.buf[addr-w.base : w.n], nil
	}
	n := len(w.buf) - int(addr%uint64(len(w.buf)))
	local := []unix.Iovec{{Base: &w.buf[0]}}
	local[0].SetLen(n)
	got, err := unix.ProcessVMReadv(w.pid, local, []unix.RemoteIovec{{Base: uintptr(addr), Len: n}}, 0)
	w.base, w.n = addr, max(got, 0)
	if w.n == 0 {
		if err == nil {
			err = unix.EFAULT
		}
		return nil, err
	}
	return w.buf[:w.n], nil
}

func (w *memWindow) pointer(addr uint64) (uint64, error) {
	b, err := w.at(addr)
	if err != nil {
		return 0, err
	}
	if len(b) < 8 {
		if b, err = readMem(w.pid, addr, 8); err != nil || len(b) < 8 {
			return 0, unix.EFAULT
		}
	}
	return binary.NativeEndian.Uint64(b), nil
}

// cstring reads a NUL-terminated string of at most limit bytes.
func (w *memWindow) cstring(addr uint64, limit int) (string, error) {
	if addr == 0 {
		return "", unix.EFAULT
	}
	var out []byte
	for len(out) < limit {
		b, err := w.at(addr + uint64(len(out)))
		if err != nil {
			return "", err
		}
		b = b[:min(len(b), limit-len(out))]
		if i := bytes.IndexByte(b, 0); i >= 0 {
			return string(append(out, b[:i]...)), nil
		}
		out = append(out, b...)
	}
	return "", unix.ENAMETOOLONG
}

func execEnv(pid int, envp uint64) (name, phase string) {
	const maxEnv = 4096
	ptrs, strs := &memWindow{pid: pid}, &memWindow{pid: pid}
	for i := 0; i < maxEnv && envp != 0; i++ {
		ptr, err := ptrs.pointer(envp + uint64(i*8))
		if err != nil || ptr == 0 {
			return
		}
		s, err := strs.cstring(ptr, 1024)
		if err != nil {
			continue
		}
		if v, ok := strings.CutPrefix(s, "npm_package_name="); ok {
			name = v
		} else if v, ok := strings.CutPrefix(s, "npm_lifecycle_event="); ok {
			phase = v
		}
		if name != "" && phase != "" {
			return
		}
	}
	return
}

// execArgv reads the arguments passed to an exec, as far as the caps allow.
// Arguments past the caps are left out, and an unreadable one ends the list.
func execArgv(pid int, argvp uint64) []string {
	const maxArgs, maxArg = 64, 256
	ptrs, strs := &memWindow{pid: pid}, &memWindow{pid: pid}
	var argv []string
	for i := 0; i < maxArgs && argvp != 0; i++ {
		ptr, err := ptrs.pointer(argvp + uint64(i*8))
		if err != nil || ptr == 0 {
			break
		}
		s, err := strs.cstring(ptr, maxArg)
		if err != nil {
			break
		}
		argv = append(argv, s)
	}
	return argv
}

// inPackageDir reports whether cwd is <prefix>/node_modules/<name>, where
// <prefix> is a pnpm virtual store entry for name when it sits in .pnpm.
func inPackageDir(cwd, name string) bool {
	slashes := strings.Count(name, "/")
	if name == "" || slashes > 1 || (slashes == 1) != strings.HasPrefix(name, "@") {
		return false
	}
	i := strings.LastIndex(cwd, "/node_modules/")
	if i < 0 || cwd[i+len("/node_modules/"):] != name {
		return false
	}
	store := cwd[:i]
	if filepath.Base(filepath.Dir(store)) == ".pnpm" {
		return strings.HasPrefix(filepath.Base(store), strings.ReplaceAll(name, "/", "+")+"@")
	}
	return true
}
