//go:build linux && (amd64 || arm64)

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	confinedWorkers = 8
	killRounds      = 50
	statusGrace     = 200 * time.Millisecond
)

// Run executes c.Argv under the supervisor and returns once the command and
// every process it left behind are gone.
func Run(ctx context.Context, c Config) (Result, error) {
	var res Result
	if len(c.Argv) == 0 {
		return res, errors.New("engine: empty command")
	}
	if c.Resolvers == nil {
		c.Resolvers = defaultResolvers()
	}
	tmp := tempDir(c.Env)
	// The command must not be able to read or trace the supervisor through /proc.
	if prev, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0); err == nil {
		unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
		defer unix.Prctl(unix.PR_SET_DUMPABLE, uintptr(prev), 0, 0, 0)
	}
	var pool, connPool *confined
	if c.Bound != nil {
		var err error
		if pool, connPool, err = newPools(c.Bound, tmp); err != nil {
			return res, err
		}
	}
	closePools := func() {
		if pool != nil {
			pool.close()
			connPool.close()
		}
	}
	fail := func(err error) (Result, error) {
		closePools()
		return res, err
	}

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fail(err)
	}
	defer unix.Close(fds[0])
	statusR, statusW, err := os.Pipe()
	if err != nil {
		unix.Close(fds[1])
		return fail(err)
	}
	defer statusR.Close()
	statusCh := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(statusR)
		statusCh <- b
	}()

	sigs := make(chan os.Signal, 8)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(sigs)
	unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
	defer unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0)

	sock := os.NewFile(uintptr(fds[1]), "shim-socket")
	cmd := exec.Command("/proc/self/exe", shimMarker)
	cmd.Env, cmd.Dir = c.Env, c.Dir
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.ExtraFiles = []*os.File{sock, statusW}
	err = cmd.Start()
	sock.Close()
	statusW.Close()
	if err != nil {
		return fail(fmt.Errorf("engine: start: %w", err))
	}
	// The shim inherited the caller's umask; from here the supervisor creates
	// files itself and applies the command's umask explicitly.
	defer unix.Umask(unix.Umask(0))

	interrupted := new(atomic.Bool)
	stopSignals := make(chan struct{})
	defer close(stopSignals)
	go forwardSignals(ctx, sigs, cmd.Process.Pid, interrupted, stopSignals)

	payload, _ := json.Marshal(shimPayload{Argv: c.Argv, Bound: c.Bound, Tmp: tmp})
	for len(payload) > 0 {
		n, err := unix.Write(fds[0], payload)
		if err != nil && err != unix.EINTR {
			break
		}
		payload = payload[max(n, 0):]
	}

	lfd, err := receiveListener(fds[0])
	var sup *supervisor
	if err == nil {
		workspace := c.Dir
		if workspace == "" {
			workspace, _ = os.Getwd()
		}
		if real, err := filepath.EvalSymlinks(workspace); err == nil {
			workspace = real
		}
		sup, err = newSupervisor(c, lfd, newProcTable(cmd.Process.Pid, workspace), pool, connPool)
		if err != nil {
			unix.Close(lfd)
			cmd.Process.Kill()
			cmd.Wait()
			return fail(err)
		}
	}
	cmd.Wait()
	// A descendant holding the write end must not keep the read open.
	statusR.SetReadDeadline(time.Now().Add(statusGrace))
	status := <-statusCh
	if sup != nil {
		res.Leftover = killTree()
		if !sup.stop() {
			res.Notes = append(res.Notes, "a handler did not finish and the listener was left open")
		}
	} else {
		closePools()
	}
	if len(status) > 0 {
		return res, shimError(status)
	}
	if err != nil {
		return res, fmt.Errorf("engine: receive listener: %w", err)
	}

	res.Interrupted = interrupted.Load()
	res.ExitCode = exitCode(cmd.ProcessState)
	res.Lost = int(sup.lost.Load())
	if res.Lost > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("%d notifications could not be handled", res.Lost))
	}
	if sup.loopErr != nil {
		res.Notes = append(res.Notes, "supervisor stopped early: "+sup.loopErr.Error())
	}
	observed := res.Lost == 0 && sup.loopErr == nil
	res.Coverage.File, res.Coverage.Process = observed, observed
	res.Coverage.Network = observed && !sup.net.degraded.Load()
	if sup.net.degraded.Load() || sup.net.racy.Load() {
		res.Notes = append(res.Notes, "connect observed without socket emulation (racy)")
	}
	return res, nil
}

func newPools(b *Bound, tmp string) (files, conns *confined, err error) {
	abi := landlockABI()
	if abi < requiredABI(b) {
		return nil, nil, fmt.Errorf("%w: ABI %d", ErrLandlock, abi)
	}
	rs, err := newRuleset(b, tmp, abi)
	if err != nil {
		if errors.Is(err, ErrBound) {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("%w: %v", ErrLandlock, err)
	}
	defer unix.Close(rs)
	if files, err = newConfined(rs, confinedWorkers); err == nil {
		if conns, err = newConfined(rs, confinedWorkers); err != nil {
			files.close()
		}
	}
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrLandlock, err)
	}
	return files, conns, nil
}

func receiveListener(sock int) (int, error) {
	oob := make([]byte, unix.CmsgSpace(4))
	_, oobn, _, _, err := unix.Recvmsg(sock, make([]byte, 1), oob, unix.MSG_CMSG_CLOEXEC)
	if err != nil {
		return -1, err
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(msgs) == 0 {
		return -1, errors.New("no listener received")
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) != 1 {
		return -1, errors.New("no listener received")
	}
	return fds[0], nil
}

func shimError(status []byte) error {
	msg := string(status[1:])
	switch status[0] {
	case statusNotFound:
		return fmt.Errorf("%w: %s", ErrNotFound, msg)
	case statusNotExecutable:
		return fmt.Errorf("%w: %s", ErrNotExecutable, msg)
	case statusLandlock:
		return fmt.Errorf("%w: %s", ErrLandlock, msg)
	}
	return errors.New("engine: shim: " + msg)
}

func exitCode(ps *os.ProcessState) int {
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return ps.ExitCode()
}

func forwardSignals(ctx context.Context, sigs <-chan os.Signal, pid int, interrupted *atomic.Bool, stop <-chan struct{}) {
	done := ctx.Done()
	for {
		select {
		case sig := <-sigs:
			interrupted.Store(true)
			unix.Kill(pid, sig.(syscall.Signal))
		case <-done:
			interrupted.Store(true)
			unix.Kill(pid, syscall.SIGTERM)
			done = nil
		case <-stop:
			return
		}
	}
}

func tempDir(env []string) string {
	if env == nil {
		env = os.Environ()
	}
	for _, e := range slices.Backward(env) {
		if v, ok := strings.CutPrefix(e, "TMPDIR="); ok && v != "" {
			return v
		}
	}
	return "/tmp"
}

type descendant struct {
	pid    int
	zombie bool
	name   string
}

func descendants(self int) []descendant {
	ents, _ := os.ReadDir("/proc")
	kids := map[int][]int{}
	stats := map[int]stat{}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if st, err := readStat(pid); err == nil {
			stats[pid] = st
			kids[st.ppid] = append(kids[st.ppid], pid)
		}
	}
	var out []descendant
	for stack := slices.Clone(kids[self]); len(stack) > 0; {
		pid := stack[len(stack)-1]
		stack = append(stack[:len(stack)-1], kids[pid]...)
		name := readExe(pid)
		if name == "" {
			name = stats[pid].comm
		}
		out = append(out, descendant{pid, stats[pid].state == 'Z', name})
	}
	return out
}

// killTree stops every descendant, which are the processes the subreaper
// inherited, until none is new, so a fast forker cannot outrun the kill, then
// kills and reaps them. It returns the programs that were still running.
func killTree() []string {
	var left []string
	stopped := map[int]bool{}
	for range killRounds {
		fresh := false
		for _, d := range descendants(os.Getpid()) {
			if !d.zombie && !stopped[d.pid] {
				fresh, stopped[d.pid] = true, true
				left = append(left, d.name)
				unix.Kill(d.pid, syscall.SIGSTOP)
			}
		}
		if !fresh {
			break
		}
	}
	for range killRounds {
		ds := descendants(os.Getpid())
		if len(ds) == 0 {
			break
		}
		for _, d := range ds {
			if !d.zombie {
				unix.Kill(d.pid, syscall.SIGKILL)
			}
			unix.Wait4(d.pid, nil, unix.WNOHANG, nil)
		}
		time.Sleep(10 * time.Millisecond)
	}
	return left
}
