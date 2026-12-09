//go:build linux && (amd64 || arm64)

package engine

import (
	"bytes"
	"errors"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/scoutbin/pin/internal/event"
)

const (
	respContinue = 1
	addfdSend    = 2
	maxPath      = 4096
	drainTimeout = 2 * time.Second
	maxHandlers  = 128
)

type notif struct {
	ID    uint64
	Pid   uint32
	Flags uint32
	Nr    int32
	Arch  uint32
	IP    uint64
	Args  [6]uint64
}

type resp struct {
	ID    uint64
	Val   int64
	Error int32
	Flags uint32
}

type addfd struct {
	ID       uint64
	Flags    uint32
	SrcFD    uint32
	NewFD    uint32
	NewFlags uint32
}

func ioctlNr(dir, nr, size uintptr) uintptr { return dir<<30 | size<<16 | '!'<<8 | nr }

var (
	ioctlRecv  = ioctlNr(3, 0, unsafe.Sizeof(notif{}))
	ioctlSend  = ioctlNr(3, 1, unsafe.Sizeof(resp{}))
	ioctlValid = ioctlNr(1, 2, 8)
	ioctlAddfd = ioctlNr(1, 3, unsafe.Sizeof(addfd{}))
)

func ioctl(fd int, req uintptr, p unsafe.Pointer) error {
	for {
		_, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), req, uintptr(p))
		switch e {
		case 0:
			return nil
		case unix.EINTR:
		default:
			return e
		}
	}
}

// injectAndSend answers a call with a descriptor installed in the caller. With
// addfdSend the kernel marks the call as answered before the caller installs
// the descriptor. A signal that interrupts the wait for the install withdraws
// the request but leaves the call answered, and the caller then returns 0 to
// userspace. No signal may reach the thread until the ioctl is done.
func injectAndSend(lfd int, add *addfd) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	all, prev := ^uint64(0), uint64(0)
	const sigsetSize = 8
	if _, _, e := unix.RawSyscall6(unix.SYS_RT_SIGPROCMASK, unix.SIG_SETMASK, uintptr(unsafe.Pointer(&all)), uintptr(unsafe.Pointer(&prev)), sigsetSize, 0, 0); e != 0 {
		return e
	}
	defer unix.RawSyscall6(unix.SYS_RT_SIGPROCMASK, unix.SIG_SETMASK, uintptr(unsafe.Pointer(&prev)), 0, sigsetSize, 0, 0)
	return ioctl(lfd, ioctlAddfd, unsafe.Pointer(add))
}

type supervisor struct {
	cfg      Config
	lfd      int
	wake     [2]int
	handlers map[uint32]*spec
	procs    *procTable
	pool     *confined // non-nil when enforcing with Landlock
	connPool *confined // confined connects, apart so they cannot starve file opens
	slots    chan struct{}
	quit     chan struct{}
	net      *network
	wg       sync.WaitGroup
	evMu     sync.Mutex
	lost     atomic.Int64
	done     chan struct{}
	loopErr  error
}

func newSupervisor(cfg Config, lfd int, procs *procTable, pool, connPool *confined) (*supervisor, error) {
	var wake [2]int
	if err := unix.Pipe2(wake[:], unix.O_CLOEXEC); err != nil {
		return nil, err
	}
	s := &supervisor{cfg: cfg, lfd: lfd, wake: wake, handlers: syscallTable(), procs: procs, pool: pool, connPool: connPool, net: newNetwork(cfg.Resolvers),
		slots: make(chan struct{}, maxHandlers), quit: make(chan struct{}), done: make(chan struct{})}
	go func() {
		s.loopErr = s.loop()
		close(s.done)
	}()
	return s, nil
}

// stop ends polling, waits for in-flight handlers and only then closes the
// listener. It returns false when a handler did not finish and the listener
// was left open.
func (s *supervisor) stop() bool {
	close(s.quit)
	unix.Write(s.wake[1], []byte{1})
	<-s.done
	drained := make(chan struct{})
	go func() { s.wg.Wait(); close(drained) }()
	ok := true
	select {
	case <-drained:
		unix.Close(s.lfd)
	case <-time.After(drainTimeout):
		ok = false
	}
	unix.Close(s.wake[0])
	unix.Close(s.wake[1])
	s.net.closeAll()
	if s.pool != nil {
		s.pool.close()
		s.connPool.close()
	}
	return ok
}

func (s *supervisor) loop() error {
	fds := []unix.PollFd{{Fd: int32(s.lfd), Events: unix.POLLIN}, {Fd: int32(s.wake[0]), Events: unix.POLLIN}}
	for {
		fds[0].Revents, fds[1].Revents = 0, 0
		if _, err := unix.Poll(fds, -1); err != nil {
			if err == unix.EINTR {
				continue
			}
			return err
		}
		switch {
		case fds[1].Revents != 0:
			return nil
		case fds[0].Revents&unix.POLLIN != 0:
			select {
			case s.slots <- struct{}{}:
			case <-s.quit:
				return nil
			}
			var n notif
			if err := ioctl(s.lfd, ioctlRecv, unsafe.Pointer(&n)); err != nil {
				<-s.slots
				if err == unix.ENOENT {
					continue
				}
				return err
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer func() { <-s.slots }()
				s.serve(n)
			}()
		case fds[0].Revents&unix.POLLHUP != 0:
			return nil
		case fds[0].Revents != 0:
			return errors.New("listener poll error")
		}
	}
}

func (s *supervisor) serve(n notif) {
	defer func() {
		if recover() != nil {
			s.lost.Add(1)
			s.send(n.ID, 0, unix.EPERM, 0)
		}
	}()
	c := &call{s: s, n: &n, spec: s.handlers[uint32(n.Nr)]}
	if c.spec == nil {
		c.cont()
		return
	}
	t, err := readTask(n.Pid)
	if err != nil {
		if c.alive() {
			c.degrade()
		}
		return
	}
	c.t = t
	c.spec.handle(c)
}

func (s *supervisor) send(id uint64, val int64, errno unix.Errno, flags uint32) error {
	r := resp{ID: id, Val: val, Error: -int32(errno), Flags: flags}
	return ioctl(s.lfd, ioctlSend, unsafe.Pointer(&r))
}

// check asks the policy about ev. A denied event is delivered as blocked.
func (s *supervisor) check(ev *event.Event) bool {
	if s.decide(ev) {
		return true
	}
	s.emit(*ev)
	return false
}

// decide asks Check about ev and marks it blocked when refused. It reports
// nothing.
func (s *supervisor) decide(ev *event.Event) bool {
	if s.cfg.Check == nil {
		return true
	}
	s.evMu.Lock()
	defer s.evMu.Unlock()
	if s.cfg.Check(*ev) {
		return true
	}
	ev.Blocked = true
	return false
}

// report sends the answer to a call and delivers ev only when the kernel took
// it. A notification that a signal cancelled is sent again, so an event for it
// would be reported twice. Holding the event lock across the answer orders ev
// before whatever the answered call does next.
func (s *supervisor) report(answer func() error, evs ...event.Event) error {
	s.evMu.Lock()
	defer s.evMu.Unlock()
	err := answer()
	if err == nil && s.cfg.OnEvent != nil {
		for _, ev := range evs {
			s.cfg.OnEvent(ev)
		}
	}
	return err
}

func (s *supervisor) emit(ev event.Event) {
	if s.cfg.OnEvent == nil {
		return
	}
	s.evMu.Lock()
	defer s.evMu.Unlock()
	s.cfg.OnEvent(ev)
}

// call is one trapped syscall of one task.
type call struct {
	s    *supervisor
	n    *notif
	t    task
	spec *spec
}

func (c *call) arg(a arg) uint64 { return c.n.Args[a-1] }

func (c *call) alive() bool {
	id := c.n.ID
	return ioctl(c.s.lfd, ioctlValid, unsafe.Pointer(&id)) == nil
}

func (c *call) sendCont() error   { return c.s.send(c.n.ID, 0, 0, respContinue) }
func (c *call) sendDeny() error   { return c.s.send(c.n.ID, 0, unix.EPERM, 0) }
func (c *call) cont()             { c.sendCont() }
func (c *call) fail(e unix.Errno) { c.s.send(c.n.ID, 0, e, 0) }
func (c *call) deny()             { c.fail(unix.EPERM) }
func (c *call) enforcing() bool   { return c.s.cfg.Check != nil || c.s.pool != nil }
func (c *call) readString(addr uint64) (string, error) {
	return readString(int(c.n.Pid), addr, maxPath)
}

// degrade answers a syscall pin could not inspect: enforcement fails closed,
// observation lets it through. Either way the event is counted as lost.
func (c *call) degrade() {
	c.s.lost.Add(1)
	if c.enforcing() {
		c.deny()
		return
	}
	c.cont()
}

// unreadable answers a syscall whose arguments could not be read. A fault is
// the caller's own bad pointer; anything else means pin cannot see the call.
func (c *call) unreadable(err error) {
	switch e := errnoOf(err); e {
	case unix.EPERM, unix.ESRCH:
		if c.alive() {
			c.degrade()
		}
	default:
		c.fail(e)
	}
}

func (c *call) newEvent(a event.Action, path string) event.Event {
	chain, attr := c.s.procs.view(c.t)
	ev := event.Event{Action: a, Path: path, Chain: chain}
	if attr != nil {
		ev.Package, ev.Phase, ev.PkgDir = attr.pkg, attr.phase, attr.dir
	}
	return ev
}

// finish checks and delivers ev, then lets the syscall run or denies it.
func (c *call) finish(ev event.Event) {
	if c.s.decide(&ev) {
		c.s.report(c.sendCont, ev)
		return
	}
	c.s.report(c.sendDeny, ev)
}

type task struct {
	tid, tgid, ppid int
	start           uint64
	umask           uint32
}

func readTask(tid uint32) (task, error) {
	t := task{tid: int(tid), umask: 0o022}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(t.tid) + "/status")
	if err != nil {
		return t, err
	}
	for line := range strings.Lines(string(b)) {
		k, v, _ := strings.Cut(line, ":")
		v = strings.TrimSpace(v)
		switch k {
		case "Tgid":
			t.tgid, _ = strconv.Atoi(v)
		case "PPid":
			t.ppid, _ = strconv.Atoi(v)
		case "Umask":
			if m, err := strconv.ParseUint(v, 8, 32); err == nil {
				t.umask = uint32(m)
			}
		}
	}
	if t.tgid == 0 {
		return t, errors.New("no tgid")
	}
	st, err := readStat(t.tgid)
	t.start = st.start
	return t, err
}

type stat struct {
	state byte
	ppid  int
	start uint64
	comm  string
}

func readStat(pid int) (stat, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return stat{}, err
	}
	open, closing := bytes.IndexByte(b, '('), bytes.LastIndexByte(b, ')')
	if open < 0 || closing < open {
		return stat{}, errors.New("malformed stat")
	}
	f := strings.Fields(string(b[closing+1:]))
	if len(f) < 20 {
		return stat{}, errors.New("short stat")
	}
	ppid, _ := strconv.Atoi(f[1])
	start, _ := strconv.ParseUint(f[19], 10, 64)
	return stat{state: f[0][0], ppid: ppid, start: start, comm: string(b[open+1 : closing])}, nil
}

// readMem reads n bytes of another process one page at a time, so a range that
// ends at an unmapped page still yields the readable prefix.
func readMem(pid int, addr uint64, n int) ([]byte, error) {
	buf := make([]byte, 0, n)
	for len(buf) < n {
		chunk := min(n-len(buf), int(4096-(addr+uint64(len(buf)))%4096))
		start := len(buf)
		buf = buf[:start+chunk]
		local := []unix.Iovec{{Base: &buf[start]}}
		local[0].SetLen(chunk)
		got, err := unix.ProcessVMReadv(pid, local, []unix.RemoteIovec{{Base: uintptr(addr) + uintptr(start), Len: chunk}}, 0)
		buf = buf[:start+max(got, 0)]
		if err != nil {
			return buf, err
		}
		if got == 0 {
			return buf, unix.EFAULT
		}
	}
	return buf, nil
}

// readString reads a NUL-terminated string of at most limit bytes.
func readString(pid int, addr uint64, limit int) (string, error) {
	if addr == 0 {
		return "", unix.EFAULT
	}
	var out []byte
	for len(out) < limit {
		chunk := min(256, limit-len(out), int(4096-(addr+uint64(len(out)))%4096))
		b, err := readMem(pid, addr+uint64(len(out)), chunk)
		if i := bytes.IndexByte(b, 0); i >= 0 {
			return string(append(out, b[:i]...)), nil
		}
		out = append(out, b...)
		if err != nil {
			return "", err
		}
	}
	return "", unix.ENAMETOOLONG
}
