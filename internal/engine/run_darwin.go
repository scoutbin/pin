package engine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/scoutbin/pin/internal/event"
)

const (
	sandboxExec     = "/usr/bin/sandbox-exec"
	logTool         = "/usr/bin/log"
	attachTimeout   = 15 * time.Second
	attachRetry     = 100 * time.Millisecond
	touchTimeout    = 5 * time.Second
	drainTimeout    = 10 * time.Second
	maxLogLineBytes = 1 << 20
)

// predicate selects the kernel's sandbox reports of allowed operations and
// the system's notice that it dropped messages.
const predicate = `(sender == "Sandbox" AND eventMessage CONTAINS " allow ") OR eventType == "lossEvent"`

// Shim is a no-op on macOS, which needs no re-executed helper.
func Shim() {}

// Run executes c.Argv in a Seatbelt sandbox that reports what the process
// tree does to the system log, and reads those reports back as events.
func Run(ctx context.Context, c Config) (Result, error) {
	var res Result
	if len(c.Argv) == 0 {
		return res, errors.New("engine: empty command")
	}
	if c.Check != nil || c.Bound != nil {
		return res, fmt.Errorf("%w: enforcing is not available on macOS", ErrUnsupported)
	}
	prog, err := lookPath(c.Argv[0], c.Env, c.Dir)
	if err != nil {
		return res, err
	}
	home, workdir := homeAndWorkdir(c)
	regexes, err := sensitiveRegexes(c.SensitiveFiles, home, workdir)
	if err != nil {
		return res, err
	}
	markers, err := newMarkers()
	if err != nil {
		return res, err
	}
	defer os.RemoveAll(markers.dir)

	stream, err := startStream(c.OnEvent, markers)
	if err != nil {
		return res, err
	}
	defer stream.close()
	if err := stream.attach(markers); err != nil {
		return res, err
	}

	sigs := make(chan os.Signal, 8)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(sigs)

	argv := append([]string{"-p", profile(regexes), prog}, c.Argv[1:]...)
	cmd := exec.Command(sandboxExec, argv...)
	cmd.Env, cmd.Dir = c.Env, c.Dir
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return res, fmt.Errorf("engine: start: %w", err)
	}
	stream.root.Store(int32(cmd.Process.Pid))

	interrupted := new(atomic.Bool)
	stopSignals := make(chan struct{})
	go forwardSignals(ctx, sigs, cmd.Process.Pid, interrupted, stopSignals)
	cmd.Wait()
	close(stopSignals)

	res.ExitCode = exitCode(cmd.ProcessState)
	res.Interrupted = interrupted.Load()
	complete := stream.drain(markers, &res)
	res.Notes = append(res.Notes, "network not observed on macOS")
	res.Coverage.File, res.Coverage.Process = complete, complete
	return res, nil
}

func homeAndWorkdir(c Config) (home, workdir string) {
	home = envValue(c.Env, "HOME")
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	workdir = c.Dir
	if workdir == "" {
		workdir, _ = os.Getwd()
	}
	return realPath(home), realPath(workdir)
}

func realPath(p string) string {
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return real
	}
	return p
}

func envValue(env []string, key string) string {
	if env == nil {
		return os.Getenv(key)
	}
	for i := len(env) - 1; i >= 0; i-- {
		if v, ok := strings.CutPrefix(env[i], key+"="); ok {
			return v
		}
	}
	return ""
}

// lookPath resolves name like a shell would, against PATH of env, and tells a
// missing program from one that cannot be executed.
func lookPath(name string, env []string, dir string) (string, error) {
	candidates := []string{name}
	if !strings.Contains(name, "/") {
		candidates = nil
		for _, d := range filepath.SplitList(envValue(env, "PATH")) {
			if d == "" {
				d = "."
			}
			candidates = append(candidates, filepath.Join(d, name))
		}
	}
	denied := error(nil)
	for _, p := range candidates {
		probe := p
		if !filepath.IsAbs(p) && dir != "" {
			probe = filepath.Join(dir, p)
		}
		st, err := os.Stat(probe)
		switch {
		case err != nil:
			if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
				denied = err
			}
		case st.IsDir() || st.Mode()&0o111 == 0 || unix.Access(probe, unix.X_OK) != nil:
			denied = fmt.Errorf("%s: permission denied", p)
		default:
			return p, nil
		}
	}
	if denied != nil {
		return "", fmt.Errorf("%w: %v", ErrNotExecutable, denied)
	}
	return "", fmt.Errorf("%w: %s", ErrNotFound, name)
}

// markers are files whose sandboxed read tells the reader that the stream has
// reached a point in time. The command can read them too, so only reports
// from the helper processes that touch starts count.
type markers struct {
	dir, start, end string
	helpers         *pidSet
}

type pidSet struct {
	mu   sync.Mutex
	pids map[int]bool
}

func (s *pidSet) add(pid int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pids[pid] = true
}

func (s *pidSet) has(pid int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pids[pid]
}

func newMarkers() (markers, error) {
	dir, err := os.MkdirTemp("", "pin-")
	if err != nil {
		return markers{}, err
	}
	m := markers{dir: realPath(dir), helpers: &pidSet{pids: map[int]bool{}}}
	m.start, m.end = filepath.Join(m.dir, "start"), filepath.Join(m.dir, "end")
	for _, f := range []string{m.start, m.end} {
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			os.RemoveAll(dir)
			return markers{}, err
		}
	}
	return m, nil
}

// touch makes the kernel report a read of file from a sandboxed process.
func (m markers) touch(file string) {
	ctx, cancel := context.WithTimeout(context.Background(), touchTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, sandboxExec, "-p", markerProfile(m.dir), "/bin/cat", file)
	if cmd.Start() != nil {
		return
	}
	m.helpers.add(cmd.Process.Pid)
	cmd.Wait()
}

// logStream is a running `log stream` and the reader of its output.
type logStream struct {
	cmd      *exec.Cmd
	root     atomic.Int32
	started  chan struct{} // closed on the start marker
	finished chan struct{} // closed on the end marker
	ended    chan struct{} // closed when the reader has stopped
	// below are written by the reader and read after ended is closed
	lost     bool
	garbled  bool
	err      error // the reader's failure, if any
	overload bool
	tree     *tree
}

func startStream(onEvent func(event.Event), m markers) (*logStream, error) {
	cmd := exec.Command(logTool, "stream", "--style", "ndjson", "--predicate", predicate)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("engine: log stream: %w", err)
	}
	s := &logStream{
		cmd:     cmd,
		started: make(chan struct{}), finished: make(chan struct{}), ended: make(chan struct{}),
		tree: newTree(kernelParent),
	}
	go s.read(out, m, onEvent)
	return s, nil
}

func (s *logStream) read(out io.Reader, m markers, onEvent func(event.Event)) {
	defer close(s.ended)
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 0, 64<<10), maxLogLineBytes)
	var sec string
	var inSec int
	var started bool
	for sc.Scan() {
		r, lost, ok := parseReport(sc.Bytes())
		if lost {
			s.lost = true
			continue
		}
		if r.ambiguous {
			s.garbled = true
			continue
		}
		if !ok {
			continue
		}
		if r.sec != sec {
			sec, inSec = r.sec, 0
		}
		if inSec++; inSec > maxReportsPerSecond {
			s.overload = true
		}
		switch {
		case r.op == "file-read-data" && r.path == m.start && m.helpers.has(r.pid):
			if !started {
				started = true
				close(s.started)
			}
			continue
		case r.op == "file-read-data" && r.path == m.end && m.helpers.has(r.pid):
			close(s.finished)
			return
		}
		if !started {
			continue
		}
		s.tree.root = int(s.root.Load())
		if ev, ok := s.tree.apply(r); ok && onEvent != nil {
			onEvent(ev)
		}
	}
	if err := sc.Err(); err != nil {
		s.err = fmt.Errorf("engine: reading the log stream: %w", err)
	}
}

// attach returns once the stream delivers a marker, so that no report of the
// command is missed.
func (s *logStream) attach(m markers) error {
	tick := time.NewTicker(attachRetry)
	defer tick.Stop()
	timeout := time.After(attachTimeout)
	m.touch(m.start)
	for {
		select {
		case <-s.started:
			return nil
		case <-s.ended:
			if s.err != nil {
				return s.err
			}
			return errors.New("engine: log stream ended before the command started")
		case <-timeout:
			return errors.New("engine: log stream did not deliver the start marker")
		case <-tick.C:
			m.touch(m.start)
		}
	}
}

// drain waits for the end marker so no report of the command is left in the
// stream, and says whether everything was observed.
func (s *logStream) drain(m markers, res *Result) bool {
	m.touch(m.end)
	select {
	case <-s.finished:
	case <-s.ended:
	case <-time.After(drainTimeout):
	}
	s.close()
	complete := true
	select {
	case <-s.finished:
	default:
		complete = false
	}
	switch {
	case s.err != nil && !complete:
		res.Notes = append(res.Notes, s.err.Error())
	case !complete:
		res.Notes = append(res.Notes, "the log stream did not deliver the end marker")
	}
	if s.lost {
		complete = false
		res.Notes = append(res.Notes, "the system dropped log messages")
	}
	if s.garbled {
		complete = false
		res.Notes = append(res.Notes, "a log message named its process or path ambiguously and was not attributed")
	}
	if s.overload {
		complete = false
		res.Notes = append(res.Notes, fmt.Sprintf("more than %d reports per second; the kernel may have dropped some", maxReportsPerSecond))
	}
	if left := s.tree.running(s.root.Load()); len(left) > 0 {
		complete = false
		res.Notes = append(res.Notes, fmt.Sprintf("%d processes still running after the command exited: %s", len(left), strings.Join(left, ", ")))
	}
	return complete
}

func (s *logStream) close() {
	s.cmd.Process.Kill()
	<-s.ended
	s.cmd.Wait()
}
