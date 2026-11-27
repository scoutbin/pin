//go:build linux && (amd64 || arm64)

package engine

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	shimMarker = "__pin-shim"
	sockFD     = 3
	statusFD   = 4

	statusNotFound      = 'N'
	statusNotExecutable = 'X'
	statusLandlock      = 'L'
	statusFailure       = 'F'
)

// shimPayload is what the supervisor sends the shim over the socket.
type shimPayload struct {
	Argv  []string
	Bound *Bound
	Tmp   string
}

type fdReader int

func (r fdReader) Read(p []byte) (int, error) {
	for {
		n, err := unix.Read(int(r), p)
		if err == unix.EINTR {
			continue
		}
		if n == 0 && err == nil {
			return 0, errors.New("socket closed")
		}
		return max(n, 0), err
	}
}

// Shim must be called first thing in main. When this process was started as
// the shim it installs the filter, hands the listener over and executes the
// command, and never returns.
func Shim() {
	if len(os.Args) != 2 || os.Args[1] != shimMarker {
		return
	}
	if t, err := unix.GetsockoptInt(sockFD, unix.SOL_SOCKET, unix.SO_TYPE); err != nil || t != unix.SOCK_STREAM {
		return
	}
	os.Exit(runShim())
}

func shimFail(code byte, err error) int {
	unix.Write(statusFD, append([]byte{code}, err.Error()...))
	return 127
}

func runShim() int {
	runtime.LockOSThread()
	unix.CloseOnExec(statusFD)
	unix.CloseOnExec(sockFD)
	var p shimPayload
	if err := json.NewDecoder(fdReader(sockFD)).Decode(&p); err != nil || len(p.Argv) == 0 {
		return shimFail(statusFailure, errors.New("invalid shim payload"))
	}
	path, err := exec.LookPath(p.Argv[0])
	switch {
	case errors.Is(err, os.ErrNotExist), errors.Is(err, exec.ErrNotFound):
		return shimFail(statusNotFound, err)
	case err != nil:
		return shimFail(statusNotExecutable, err)
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return shimFail(statusFailure, err)
	}
	if p.Bound != nil {
		rs, err := newRuleset(p.Bound, p.Tmp, landlockABI())
		if err == nil {
			err = restrictSelf(rs)
			unix.Close(rs)
		}
		if err != nil {
			return shimFail(statusLandlock, err)
		}
	}

	// The goroutine owns an unfiltered thread, created before the filter, for
	// the handover: a thread that is filtered could block on a trapped call
	// the supervisor has not yet started to serve.
	ready, listener, sent := make(chan struct{}), make(chan int), make(chan error)
	go func() {
		runtime.LockOSThread()
		close(ready)
		sent <- unix.Sendmsg(sockFD, []byte{1}, unix.UnixRights(<-listener), nil, 0)
	}()
	<-ready
	lfd, err := installFilter(buildFilter(syscallTable()))
	if err != nil {
		return shimFail(statusFailure, err)
	}
	listener <- lfd
	if err := <-sent; err != nil {
		return shimFail(statusFailure, err)
	}
	unix.Close(lfd)
	unix.Close(sockFD)
	err = syscall.Exec(path, p.Argv, os.Environ())
	switch errnoOf(err) {
	case unix.ENOENT, unix.ENOTDIR:
		return shimFail(statusNotFound, err)
	case unix.EACCES, unix.ENOEXEC, unix.EPERM:
		return shimFail(statusNotExecutable, err)
	}
	return shimFail(statusFailure, err)
}
