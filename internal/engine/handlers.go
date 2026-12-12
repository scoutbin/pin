//go:build linux && (amd64 || arm64)

package engine

import (
	"maps"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/scoutbin/pin/internal/event"
)

// arg is a 1-based syscall argument index, so the zero value means unused.
type arg uint8

const (
	none arg = iota
	a0
	a1
	a2
	a3
	a4
	a5
)

// operand is a path argument with the directory descriptor it is relative to.
type operand struct{ dirfd, path arg }

// spec describes how one syscall is decoded and which handler serves it. The
// filter notifies exactly the syscalls in the table.
type spec struct {
	handle                 func(*call)
	src, dst               operand
	flags, mode, env, argv arg
	size                   arg // open_how size; set only for openat2
	implied                uint32
	action                 event.Action
	reportDst              bool     // the event concerns dst, not src
	create                 bool     // the event concerns a path that must not exist yet
	onlyArg0               []uint32 // when set, only calls whose first argument is listed are notified
}

func syscallTable() map[uint32]*spec {
	t := map[uint32]*spec{
		unix.SYS_OPENAT:    {handle: handleOpen, src: operand{a0, a1}, flags: a2, mode: a3},
		unix.SYS_OPENAT2:   {handle: handleOpen, src: operand{a0, a1}, flags: a2, size: a3},
		unix.SYS_EXECVE:    {handle: handleExec, src: operand{path: a0}, argv: a1, env: a2},
		unix.SYS_EXECVEAT:  {handle: handleExec, src: operand{a0, a1}, argv: a2, env: a3, flags: a4},
		unix.SYS_RENAMEAT:  {handle: handleFS, action: event.Move, src: operand{a0, a1}, dst: operand{a2, a3}},
		unix.SYS_RENAMEAT2: {handle: handleFS, action: event.Move, src: operand{a0, a1}, dst: operand{a2, a3}},
		unix.SYS_UNLINKAT:  {handle: handleFS, action: event.Delete, src: operand{a0, a1}},
		unix.SYS_LINKAT:    {handle: handleFS, action: event.Write, src: operand{a0, a1}, dst: operand{a2, a3}, reportDst: true, create: true},
		unix.SYS_SYMLINKAT: {handle: handleFS, action: event.Write, src: operand{a1, a2}, create: true},
		unix.SYS_TRUNCATE:  {handle: handleFS, action: event.Write, src: operand{path: a0}},
		unix.SYS_SOCKET:    {handle: handleSocket, onlyArg0: []uint32{unix.AF_INET, unix.AF_INET6}},
		unix.SYS_CONNECT:   {handle: handleConnect},
		unix.SYS_BIND:      {handle: handleBind},
		unix.SYS_SENDTO:    {handle: handleSend},
		unix.SYS_SENDMSG:   {handle: handleSend},
		unix.SYS_SENDMMSG:  {handle: handleSend},
	}
	maps.Copy(t, legacySyscalls())
	return t
}

// dirLink is the /proc link to the directory a relative path of o resolves
// against: the cwd, or the directory fd operand.
func (c *call) dirLink(o operand) string {
	if o.dirfd != none && int32(c.arg(o.dirfd)) != unix.AT_FDCWD {
		return c.fdLink(o.dirfd)
	}
	return "/proc/" + strconv.Itoa(c.t.tid) + "/cwd"
}

// fdLink is the /proc link to the descriptor held in argument arg.
func (c *call) fdLink(a arg) string {
	return "/proc/" + strconv.Itoa(c.t.tid) + "/fd/" + strconv.Itoa(int(int32(c.arg(a))))
}

// base is the directory a relative path of o resolves against.
func (c *call) base(o operand) (string, error) {
	p, err := os.Readlink(c.dirLink(o))
	if err == nil && !filepath.IsAbs(p) {
		err = unix.ENOTDIR
	}
	return p, err
}

// resolve makes raw absolute and clean without following symlinks, in the
// context of the calling task.
func (c *call) resolve(o operand, raw string) (string, error) {
	if filepath.IsAbs(raw) {
		return c.procPath(filepath.Clean(raw)), nil
	}
	b, err := c.base(o)
	if err != nil {
		return "", err
	}
	return c.procPath(filepath.Join(b, raw)), nil
}

// canon resolves symlinks in the directory part of p, leaving the final name.
// A directory that does not exist keeps p, as the call fails on its own. Any
// other failure, such as a magic link, means the real path is unknown.
func (c *call) canon(p string) (string, bool) {
	dir, name := filepath.Split(p)
	resolve := uint64(unix.RESOLVE_NO_MAGICLINKS)
	if c.ownTask(p) {
		resolve = 0
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, dir, &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: resolve})
	switch errnoOf(err) {
	case 0:
	case unix.ENOENT, unix.ENOTDIR:
		return p, true
	default:
		return "", false
	}
	defer unix.Close(fd)
	real := fdPath(fd)
	if ownProc(real) {
		return "", false
	}
	if !filepath.IsAbs(real) || strings.HasSuffix(real, " (deleted)") {
		return p, true
	}
	return filepath.Join(real, name), true
}

func (c *call) fsPath(o operand) (string, bool) {
	raw, err := c.readString(c.arg(o.path))
	if err != nil {
		c.unreadable(err)
		return "", false
	}
	if raw == "" {
		c.cont()
		return "", false
	}
	p, err := c.resolve(o, raw)
	if err != nil {
		c.degrade()
		return "", false
	}
	real, ok := c.canon(p)
	if !ok {
		c.degrade()
	}
	return real, ok
}

// handleFS serves rename, unlink, link, symlink and truncate. The kernel runs
// the call, so the check is racy by design.
func handleFS(c *call) {
	sp := c.spec
	report := sp.src
	if sp.reportDst {
		report = sp.dst
	}
	p, ok := c.fsPath(report)
	if !ok {
		return
	}
	if _, err := os.Lstat(p); (err == nil) == sp.create {
		c.cont()
		return
	}
	if !c.alive() {
		return
	}
	ev := c.newEvent(sp.action, p)
	if sp.action == event.Move {
		if ev.Dest, ok = c.fsPath(sp.dst); !ok {
			return
		}
	}
	c.finish(ev)
}

// startable opens p without side effects and reports whether it is an existing
// executable regular file, with the path that names it. A program that was
// deleted or never had a name, such as a memfd, is still found through the
// descriptor. An error means the supervisor cannot tell.
func (c *call) startable(p string) (string, bool, error) {
	resolve := uint64(unix.RESOLVE_NO_MAGICLINKS)
	if c.ownTask(p) {
		resolve = 0
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, p, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: resolve})
	switch errnoOf(err) {
	case 0:
	case unix.ENOENT, unix.ENOTDIR, unix.ENAMETOOLONG, unix.EBADF, unix.ENXIO:
		return "", false, nil
	default:
		return "", false, err
	}
	defer unix.Close(fd)
	real := fdPath(fd)
	if ownProc(real) {
		return "", false, unix.EACCES
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o111 == 0 ||
		unix.Access("/proc/self/fd/"+strconv.Itoa(fd), unix.X_OK) != nil {
		return "", false, nil
	}
	return strings.TrimSuffix(real, " (deleted)"), true, nil
}

// handleExec serves execve and execveat. Attempts that cannot succeed, such as
// PATH-search misses, are not events.
func handleExec(c *call) {
	if c.s.procs.firstExec(c.t) {
		if c.sendCont() == nil {
			c.s.procs.execDone(c.t)
		}
		return
	}
	sp := c.spec
	raw, err := c.readString(c.arg(sp.src.path))
	if err != nil {
		c.unreadable(err)
		return
	}
	var abs string
	if raw == "" && sp.flags != none && c.arg(sp.flags)&unix.AT_EMPTY_PATH != 0 {
		abs = c.fdLink(sp.src.dirfd)
	} else if abs, err = c.resolve(sp.src, raw); err != nil {
		c.cont()
		return
	}
	real, ok, err := c.startable(abs)
	if err != nil {
		c.degrade()
		return
	}
	if !ok {
		c.cont()
		return
	}
	if !c.alive() {
		return
	}
	ev := c.newEvent(event.Start, real)
	ev.Subcommand = event.Subcommand(real, execArgv(int(c.n.Pid), c.arg(sp.argv)))
	var attr *attribution
	if ev.Package == "" {
		if attr = c.s.procs.candidate(c, c.arg(sp.env)); attr != nil {
			ev.Package, ev.Phase, ev.PkgDir = attr.pkg, attr.phase, attr.dir
			ev.Chain = ev.Chain[len(ev.Chain)-1:]
		}
	}
	if !c.s.decide(&ev) {
		c.s.report(c.sendDeny, ev)
		return
	}
	c.s.procs.commitExec(c.t, attr)
	c.s.report(c.sendCont, ev)
}

// ownTask reports whether p lies under the /proc entry of the calling task.
func (c *call) ownTask(p string) bool {
	return under(p, "/proc/"+strconv.Itoa(c.t.tgid)) || under(p, "/proc/"+strconv.Itoa(c.t.tid))
}

// procPath points paths that name the calling process at its real pid, which
// the supervisor would otherwise resolve to itself.
func (c *call) procPath(p string) string {
	if !filepath.IsAbs(p) {
		return p
	}
	clean := path.Clean(p)
	if !strings.HasPrefix(clean, "/proc/") && !strings.HasPrefix(clean, "/dev/") {
		return p
	}
	tgid, tid := strconv.Itoa(c.t.tgid), strconv.Itoa(c.t.tid)
	for _, a := range []struct{ from, to string }{
		{"/proc/self/fd", "/proc/" + tid + "/fd"},
		{"/proc/self/fdinfo", "/proc/" + tid + "/fdinfo"},
		{"/proc/self/cwd", "/proc/" + tid + "/cwd"},
		{"/proc/self/root", "/proc/" + tid + "/root"},
		{"/proc/self", "/proc/" + tgid},
		{"/proc/thread-self", "/proc/" + tgid + "/task/" + tid},
		{"/dev/fd", "/proc/" + tid + "/fd"},
		{"/dev/stdin", "/proc/" + tid + "/fd/0"},
		{"/dev/stdout", "/proc/" + tid + "/fd/1"},
		{"/dev/stderr", "/proc/" + tid + "/fd/2"},
	} {
		if under(clean, a.from) {
			return a.to + clean[len(a.from):]
		}
	}
	return p
}
