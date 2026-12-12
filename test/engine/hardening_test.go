//go:build linux

package engine_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/scoutbin/pin/internal/engine"
	"github.com/scoutbin/pin/internal/event"
)

func allow(event.Event) bool { return true }

func bound(dir string) *engine.Bound {
	return &engine.Bound{Writes: []string{dir}, Roots: []string{dir}, AnyPort: true}
}

// runWithin runs cfg and fails the test when it takes longer than limit.
func runWithin(t *testing.T, limit time.Duration, cfg engine.Config) (engine.Result, []event.Event) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	var events []event.Event
	cfg.OnEvent = func(ev event.Event) { events = append(events, ev) }
	res, err := engine.Run(ctx, cfg)
	if errors.Is(err, engine.ErrLandlock) {
		t.Skipf("landlock unavailable: %v", err)
	}
	if err != nil || res.Interrupted {
		t.Fatalf("exit %d, interrupted %v, err %v", res.ExitCode, res.Interrupted, err)
	}
	return res, events
}

func TestUnreadableMemoryIsNeverWaved(t *testing.T) {
	testcases := []struct {
		name    string
		check   func(event.Event) bool
		args    func(dir string) []string
		errno   string
		ran     string
		lostMin int
	}{
		{name: "open when enforcing", check: allow, args: func(dir string) []string { return []string{"open", dir + "/f"} }, errno: "EPERM", lostMin: 1},
		{name: "open when auditing", args: func(dir string) []string { return []string{"open", dir + "/f"} }, errno: "ok", lostMin: 1},
		{name: "exec when enforcing", check: allow, args: func(string) []string { return []string{"exec", "{out}"} }, errno: "EPERM", lostMin: 1},
		{name: "exec when auditing", args: func(string) []string { return []string{"exec", "{out}"} }, ran: "1", lostMin: 1},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			dir := workdir(t)
			mustWrite(t, dir+"/f", "x", 0o644)
			got, _, res := helperRunConfig(t, engine.Config{Dir: dir, Check: tc.check}, "undumpable", tc.args(dir)...)
			if got["errno"] != tc.errno || got["ran"] != tc.ran {
				t.Errorf("results = %v, want errno %q ran %q", got, tc.errno, tc.ran)
			}
			if res.Lost < tc.lostMin {
				t.Errorf("lost = %d, want at least %d", res.Lost, tc.lostMin)
			}
		})
	}
}

func TestExecThroughADescriptorIsAnEvent(t *testing.T) {
	exe, _ := os.Executable()
	exe, _ = filepath.EvalSymlinks(exe)
	testcases := []struct {
		name string
		mode string
		path func(dir string) string
	}{
		{name: "execveat with an empty path", mode: "empty", path: func(string) string { return exe }},
		{name: "proc self fd", mode: "procself", path: func(string) string { return exe }},
		{name: "dev fd", mode: "devfd", path: func(string) string { return exe }},
		{name: "memfd", mode: "memfd", path: func(string) string { return "/memfd:pin" }},
		{name: "deleted file", mode: "deleted", path: func(dir string) string { return dir + "/prog.deleted" }},
	}
	for _, tc := range testcases {
		for _, deny := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{false: "", true: " denied"}[deny], func(t *testing.T) {
				dir := workdir(t)
				cfg := engine.Config{Dir: dir}
				if deny {
					cfg.Check = func(ev event.Event) bool { return ev.Action != event.Start }
				}
				got, events, _ := helperRunConfig(t, cfg, "exec-fd", tc.mode, "{out}", dir)
				wantErrno, wantRan := "", "1"
				if deny {
					wantErrno, wantRan = "EPERM", ""
				}
				if got["errno"] != wantErrno || got["ran"] != wantRan {
					t.Errorf("results = %v, want errno %q ran %q", got, wantErrno, wantRan)
				}
				assertEvents(t, events, []want{{Action: event.Start, Path: tc.path(dir), Blocked: deny, Exactly: 1}})
			})
		}
	}
}

func TestSupervisorProcIsOffLimits(t *testing.T) {
	pid := strconv.Itoa(os.Getpid())
	tid := strconv.Itoa(unix.Gettid())
	testcases := []struct {
		name  string
		op    string
		args  func(dir string) []string
		setup func(t *testing.T, dir string)
		want  map[string]string
	}{
		{name: "supervisor pid", op: "open", args: func(string) []string { return []string{"/proc/" + pid + "/environ", "rdonly"} }, want: map[string]string{"errno": "EACCES"}},
		{name: "supervisor thread", op: "open", args: func(string) []string { return []string{"/proc/" + tid + "/environ", "rdonly"} }, want: map[string]string{"errno": "EACCES"}},
		{name: "through self and dotdot", op: "open", args: func(string) []string { return []string{"/proc/self/../" + pid + "/environ", "rdonly"} }, want: map[string]string{"errno": "EACCES"}},
		{name: "relative to /proc", op: "open-rel", args: func(string) []string { return []string{"/proc", pid + "/environ"} }, want: map[string]string{"content": "error:EACCES"}},
		{
			name:  "symlink to the supervisor",
			op:    "open",
			args:  func(dir string) []string { return []string{dir + "/link", "rdonly"} },
			setup: func(t *testing.T, dir string) { mustSymlink(t, "/proc/"+pid+"/environ", dir+"/link") },
			want:  map[string]string{"errno": "EACCES"},
		},
		{
			name:  "symlink to a magic link",
			op:    "open",
			args:  func(dir string) []string { return []string{dir + "/link", "rdonly"} },
			setup: func(t *testing.T, dir string) { mustSymlink(t, "/proc/self/fd/0", dir+"/link") },
			want:  map[string]string{"errno": "ELOOP"},
		},
		{name: "own status", op: "open", args: func(string) []string { return []string{"/proc/self/status", "rdonly"} }, want: map[string]string{"errno": "ok"}},
		{name: "own exe link", op: "open", args: func(string) []string { return []string{"/proc/self/exe", "rdonly"} }, want: map[string]string{"errno": "ok"}},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			dir := workdir(t)
			if tc.setup != nil {
				tc.setup(t, dir)
			}
			got, _, _ := helperRunConfig(t, engine.Config{Dir: dir}, tc.op, tc.args(dir)...)
			for k, v := range tc.want {
				if got[k] != v {
					t.Errorf("%s = %q, want %q", k, got[k], v)
				}
			}
		})
	}
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func TestSupervisorIsNotDumpable(t *testing.T) {
	before, _ := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	var seen []int
	cfg := shell(workdir(t), `echo x > f`)
	cfg.OnEvent = func(event.Event) {
		d, _ := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
		seen = append(seen, d)
	}
	if _, err := engine.Run(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if len(seen) == 0 {
		t.Fatal("no events")
	}
	for _, d := range seen {
		if d != 0 {
			t.Fatalf("dumpable = %d during the run, want 0", d)
		}
	}
	if after, _ := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0); after != before {
		t.Errorf("dumpable = %d after the run, want %d", after, before)
	}
}

func TestDeniedOpenHasNoSideEffects(t *testing.T) {
	testcases := []struct {
		name   string
		flags  string
		target string // what the link points to, relative to dir
		exist  bool   // the target exists beforehand with content "keep"
		errno  string
	}{
		{name: "truncate through a symlink", flags: "wronly,trunc", target: "victim", exist: true, errno: "EPERM"},
		{name: "create through a dangling symlink", flags: "wronly,creat", target: "victim", errno: "ELOOP"},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			dir := workdir(t)
			if tc.exist {
				mustWrite(t, dir+"/"+tc.target, "keep", 0o644)
			}
			mustSymlink(t, dir+"/"+tc.target, dir+"/link")
			check := func(ev event.Event) bool { return ev.Path != dir+"/"+tc.target }
			got, _ := helperRun(t, dir, check, "open", dir+"/link", tc.flags)
			if got["errno"] != tc.errno {
				t.Errorf("errno = %q, want %q", got["errno"], tc.errno)
			}
			b, err := os.ReadFile(dir + "/" + tc.target)
			switch {
			case tc.exist && string(b) != "keep":
				t.Errorf("target = %q, want it untouched", b)
			case !tc.exist && err == nil:
				t.Error("target was created")
			}
		})
	}
}

// A signal that reaches the supervisor while it injects a descriptor must not
// leave the caller with the wrong one.
func TestInjectedDescriptorSurvivesSignalsToTheSupervisor(t *testing.T) {
	dir := workdir(t)
	mustWrite(t, dir+"/f.txt", "payload\n", 0o644)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				syscall.Kill(os.Getpid(), syscall.SIGURG)
			}
		}
	}()
	got, _ := helperRun(t, dir, allow, "open-storm", dir+"/f.txt", "payload")
	close(stop)
	<-done
	if got["wrong"] != "0" {
		t.Errorf("%s of the opens returned a descriptor for another file", got["wrong"])
	}
}

func TestDescriptorPathsResolveInTheCallersContext(t *testing.T) {
	for _, mode := range []string{"devfd", "procself"} {
		t.Run(mode, func(t *testing.T) {
			dir := workdir(t)
			mustWrite(t, dir+"/sub/victim", "x", 0o644)
			deny := func(ev event.Event) bool { return !(ev.Action == event.Delete && ev.Path == dir+"/sub/victim") }
			got, events := helperRun(t, dir, deny, "unlink-fd", dir+"/sub", "victim", mode)
			if got["errno"] != "EPERM" || !exists(dir+"/sub/victim") {
				t.Errorf("errno = %q, victim exists = %v", got["errno"], exists(dir+"/sub/victim"))
			}
			assertEvents(t, events, []want{{Action: event.Delete, Path: dir + "/sub/victim", Blocked: true, Exactly: 1}})
		})
	}
}

func TestCloneCannotJoinAnotherParent(t *testing.T) {
	got, _ := helperRun(t, workdir(t), nil, "clone")
	for key, want := range map[string]string{"clone_parent": "EPERM", "clone3": "ENOSYS"} {
		if got[key] != want {
			t.Errorf("%s = %q, want %q", key, got[key], want)
		}
	}
}

func TestUnknownParentCannotClaimAttribution(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not found")
	}
	dir := workdir(t)
	pkg := dir + "/node_modules/pkg"
	mustWrite(t, pkg+"/package.json", "{}", 0o644)
	if err := syscall.Mkfifo(dir+"/wait", 0o600); err != nil {
		t.Fatal(err)
	}
	// The middle subshell exits before the innermost one makes its first
	// call, so the innermost one is first seen with a parent pin never saw.
	// The explicit redirect keeps the shell from opening /dev/null for the
	// background job, which would be a call made while the parent still lives.
	const forge = "npm_package_name=pkg npm_lifecycle_event=install"
	script := `exec 3<> ../../wait; ( ( read -t 0.6 -u 3 x; env ` + forge + ` false ) <&3 & ); env ` + forge + ` true; sleep 1`
	_, events, err := run(t, engine.Config{Argv: []string{bash, "-c", script}, Dir: pkg})
	if err != nil {
		t.Fatal(err)
	}
	assertEvents(t, events, []want{
		{Action: event.Start, Path: realPathOf("true"), Package: "pkg", Phase: "install", PkgDir: pkg, Exactly: 1},
		{Action: event.Start, Path: realPathOf("false"), Exactly: 1},
	})
}

func TestFIFOAndDeviceOpensKeepTheirFlags(t *testing.T) {
	testcases := []struct {
		name     string
		path     func(dir string) string
		flags    string
		errno    string
		nonblock string
	}{
		{name: "fifo", path: func(dir string) string { return dir + "/fifo" }, flags: "rdwr", errno: "ok", nonblock: "0"},
		{name: "fifo asked nonblocking", path: func(dir string) string { return dir + "/fifo" }, flags: "rdonly,nonblock", errno: "ok", nonblock: "1"},
		{name: "fifo without a reader", path: func(dir string) string { return dir + "/fifo" }, flags: "wronly,nonblock", errno: "ENXIO"},
		{name: "char device", path: func(string) string { return "/dev/null" }, flags: "rdonly", errno: "ok", nonblock: "0"},
		{name: "regular file", path: func(dir string) string { return dir + "/file" }, flags: "rdonly", errno: "ok", nonblock: "0"},
	}
	for _, tc := range testcases {
		for _, withBound := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{false: "", true: " with bound"}[withBound], func(t *testing.T) {
				dir := workdir(t)
				mustWrite(t, dir+"/file", "x", 0o644)
				if err := syscall.Mkfifo(dir+"/fifo", 0o600); err != nil {
					t.Fatal(err)
				}
				cfg := engine.Config{Dir: dir, Check: allow}
				if withBound {
					cfg.Bound = bound(dir)
				}
				got, _, _ := helperRunConfig(t, cfg, "open-flags", tc.path(dir), tc.flags)
				if got["errno"] != tc.errno || got["nonblock"] != tc.nonblock {
					t.Errorf("errno %q nonblock %q, want %q %q", got["errno"], got["nonblock"], tc.errno, tc.nonblock)
				}
			})
		}
	}
}

func TestFIFOHandoffBlocksUntilBothSidesArrive(t *testing.T) {
	for _, withBound := range []bool{false, true} {
		t.Run("bound="+strconv.FormatBool(withBound), func(t *testing.T) {
			dir := workdir(t)
			cfg := shell(dir, `mkfifo p; (echo hi > p) & cat p > got; wait`)
			cfg.Check = allow
			if withBound {
				cfg.Bound = bound(dir)
			}
			runWithin(t, 20*time.Second, cfg)
			if b, _ := os.ReadFile(dir + "/got"); string(b) != "hi\n" {
				t.Errorf("got %q, want hi", b)
			}
		})
	}
}

func TestBlockedFIFOOpensDoNotStarveFileOpens(t *testing.T) {
	dir := workdir(t)
	cfg := shell(dir, `for i in $(seq 24); do mkfifo f$i; (echo x > f$i) & done; sleep 0.5; echo y > out`)
	cfg.Check = allow
	cfg.Bound = bound(dir)
	res, _ := runWithin(t, 20*time.Second, cfg)
	if b, _ := os.ReadFile(dir + "/out"); string(b) != "y\n" {
		t.Errorf("out = %q, want y", b)
	}
	if len(res.Leftover) == 0 {
		t.Error("the blocked writers were not reported as leftover")
	}
}

func TestBlockedConnectsDoNotStarveFileOpens(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not found")
	}
	fd, port := fullBacklogListener(t)
	dir := workdir(t)
	started := time.Now()
	var appeared time.Duration
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Closing the listener refuses the blocked connects so the run can end.
		defer unix.Close(fd)
		for time.Since(started) < 10*time.Second {
			if exists(dir + "/out") {
				appeared = time.Since(started)
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	script := `for i in $(seq 24); do ( : < /dev/tcp/127.0.0.1/` + strconv.Itoa(port) + ` ) 2>/dev/null & done; sleep 0.5; echo y > out`
	cfg := engine.Config{Argv: []string{bash, "-c", script}, Dir: dir, Check: allow, Bound: bound(dir)}
	runWithin(t, 60*time.Second, cfg)
	<-done
	if appeared == 0 || appeared > 4*time.Second {
		t.Errorf("the file open took %v while connects were blocked", appeared)
	}
}

func TestSignalScope(t *testing.T) {
	var abi int
	if v, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, 1); e == 0 {
		abi = int(v)
	}
	if abi < 6 {
		t.Skipf("landlock ABI %d has no signal scope", abi)
	}
	dir := workdir(t)
	cfg := engine.Config{Dir: dir, Check: allow, Bound: bound(dir)}
	got, _, _ := helperRunConfig(t, cfg, "signal", strconv.Itoa(os.Getpid()))
	if got["outside"] != "EPERM" || got["self"] != "ok" {
		t.Errorf("signal to the supervisor = %q, to itself = %q, want EPERM and ok", got["outside"], got["self"])
	}
}

func TestBoundWidening(t *testing.T) {
	testcases := []struct {
		name   string
		writes func(dir string) []string
		roots  func(dir string) []string
		fails  bool
	}{
		{name: "missing prefix widens within a root", writes: func(dir string) []string { return []string{dir + "/a/b/c"} }, roots: func(dir string) []string { return []string{dir} }},
		{name: "missing prefix outside every root widens one level", writes: func(dir string) []string { return []string{dir + "/a"} }},
		{name: "missing prefix outside every root does not widen further", writes: func(dir string) []string { return []string{dir + "/a/b"} }, fails: true},
		{name: "missing root itself is not widened above", writes: func(dir string) []string { return []string{dir + "/gone/x"} }, roots: func(dir string) []string { return []string{dir + "/gone"} }, fails: true},
		{name: "the filesystem root is never a root", writes: func(dir string) []string { return []string{dir + "/a/b"} }, roots: func(string) []string { return []string{"/"} }, fails: true},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			dir := workdir(t)
			b := &engine.Bound{Writes: tc.writes(dir), AnyPort: true}
			if tc.roots != nil {
				b.Roots = tc.roots(dir)
			}
			_, _, err := run(t, engine.Config{Argv: []string{"true"}, Dir: dir, Check: allow, Bound: b})
			if !tc.fails {
				if err != nil {
					t.Fatalf("err = %v", err)
				}
				return
			}
			if !errors.Is(err, engine.ErrBound) || errors.Is(err, engine.ErrLandlock) || !strings.Contains(err.Error(), tc.writes(dir)[0]) {
				t.Errorf("err = %v, want ErrBound naming %s", err, tc.writes(dir)[0])
			}
		})
	}
}

func TestOpenBurstIsServedInFull(t *testing.T) {
	const n = 300
	cfg := shell(workdir(t), `for i in $(seq 300); do cat /dev/null & done; wait`)
	cfg.Check = allow
	res, events := runWithin(t, 120*time.Second, cfg)
	cats := 0
	for _, ev := range events {
		if ev.Action == event.Start && ev.Path == realPathOf("cat") && !ev.Blocked {
			cats++
		}
	}
	if cats != n || res.Lost != 0 {
		t.Errorf("cat starts = %d, lost = %d, want %d and 0", cats, res.Lost, n)
	}
}

func TestLeftoverForkerIsStoppedBeforeItIsKilled(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not found")
	}
	const marker = "304.25"
	dir := workdir(t)
	if err := syscall.Mkfifo(dir+"/wait", 0o600); err != nil {
		t.Fatal(err)
	}
	script := `exec 3<> wait; (while :; do sleep ` + marker + ` & read -t 0.01 -u 3 x; done) & sleep 0.5`
	cfg := engine.Config{Argv: []string{bash, "-c", script}, Dir: dir, Check: allow}
	res, _ := runWithin(t, 60*time.Second, cfg)
	if len(res.Leftover) == 0 {
		t.Error("the forker was not reported")
	}
	entries, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, e := range entries {
		if b, _ := os.ReadFile(e); strings.Contains(string(b), "sleep\x00"+marker) {
			t.Errorf("%s survived the cleanup", e)
		}
	}
}

// fullBacklogListener returns a TCP listener whose accept queue is full, so
// further connects block until it is closed.
func fullBacklogListener(t *testing.T) (fd, port int) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	if err := unix.Listen(fd, 1); err != nil {
		t.Fatal(err)
	}
	sa, _ := unix.Getsockname(fd)
	port = sa.(*unix.SockaddrInet4).Port
	for range 6 {
		c, _ := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		unix.Connect(c, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}, Port: port})
		t.Cleanup(func() { unix.Close(c) })
	}
	time.Sleep(200 * time.Millisecond)
	return fd, port
}

func TestOpenThatFailsOnItsOwnIsNotChecked(t *testing.T) {
	testcases := []struct {
		name    string
		path    string
		flags   string
		errno   string
		checked bool
	}{
		{name: "read of a missing file", path: "missing", flags: "rdonly", errno: "ENOENT"},
		{name: "create in a missing directory", path: "nodir/f", flags: "wronly,creat", errno: "ENOENT"},
		{name: "create of a missing file", path: "new", flags: "wronly,creat", errno: "EPERM", checked: true},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			dir := workdir(t)
			var checked bool
			check := func(ev event.Event) bool {
				hit := strings.HasPrefix(ev.Path, dir+"/"+tc.path)
				checked = checked || hit
				return !hit
			}
			got, _ := helperRun(t, dir, check, "open", dir+"/"+tc.path, tc.flags)
			if got["errno"] != tc.errno {
				t.Errorf("errno = %q, want %q", got["errno"], tc.errno)
			}
			if checked != tc.checked {
				t.Errorf("checked = %v, want %v", checked, tc.checked)
			}
		})
	}
}

// replaceListener keeps the seccomp listener alive through a duplicate and puts
// /dev/null on its descriptor number, which makes the supervisor's receive
// fail. It returns the duplicate.
func replaceListener(t *testing.T) int {
	t.Helper()
	ents, _ := os.ReadDir("/proc/self/fd")
	for _, e := range ents {
		fd, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if l, _ := os.Readlink("/proc/self/fd/" + e.Name()); !strings.Contains(l, "seccomp") {
			continue
		}
		keep, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 100)
		null, err2 := unix.Open("/dev/null", unix.O_RDWR|unix.O_CLOEXEC, 0)
		if err != nil || err2 != nil || unix.Dup3(null, fd, unix.O_CLOEXEC) != nil {
			t.Errorf("cannot replace the listener: %v %v", err, err2)
		}
		unix.Close(null)
		return keep
	}
	t.Error("no seccomp listener descriptor found")
	return -1
}

func TestFailedSupervisorLoopEndsTheRun(t *testing.T) {
	const limit = 15 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cfg := shell(workdir(t), `sleep 3; cat /dev/null; sleep 60`)
	var once sync.Once
	started, replaced := make(chan struct{}), make(chan int, 1)
	cfg.OnEvent = func(event.Event) { once.Do(func() { close(started) }) }
	go func() {
		<-started
		// The command is idle in its first sleep, so no handler is using the
		// listener when it is replaced.
		time.Sleep(time.Second)
		replaced <- replaceListener(t)
	}()
	start := time.Now()
	res, err := engine.Run(ctx, cfg)
	if errors.Is(err, engine.ErrLandlock) {
		t.Skipf("landlock unavailable: %v", err)
	}
	if keep := <-replaced; keep > 0 {
		unix.Close(keep)
	}
	if err != nil || res.Interrupted || time.Since(start) > limit/2 {
		t.Fatalf("err %v, interrupted %v after %v", err, res.Interrupted, time.Since(start))
	}
	if res.Coverage.File || res.Coverage.Process || res.Coverage.Network || !strings.Contains(strings.Join(res.Notes, ";"), "supervisor stopped early") {
		t.Errorf("coverage %+v, notes %v", res.Coverage, res.Notes)
	}
}

func TestPathsThroughAMagicLinkAreNeverMisnamed(t *testing.T) {
	testcases := []struct {
		name     string
		check    func(event.Event) bool
		wantKept bool
	}{
		{name: "auditing", wantKept: false},
		{name: "enforcing", check: allow, wantKept: true},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			dir := workdir(t)
			mustWrite(t, dir+"/f", "x", 0o644)
			mustSymlink(t, "/proc/self/root", dir+"/link")
			cfg := shell(dir, "rm link"+dir+"/f; true")
			cfg.Check = tc.check
			res, events := runWithin(t, 20*time.Second, cfg)
			if res.Lost == 0 {
				t.Error("the unresolvable path was not counted as lost")
			}
			for _, ev := range events {
				if strings.HasPrefix(ev.Path, dir+"/link") {
					t.Errorf("event names the unresolved path %q", ev.Path)
				}
			}
			if _, err := os.Stat(dir + "/f"); (err == nil) != tc.wantKept {
				t.Errorf("f kept = %v, want %v", err == nil, tc.wantKept)
			}
		})
	}
}
