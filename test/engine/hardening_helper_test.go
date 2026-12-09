//go:build linux

package engine_test

import (
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// hardeningHelper runs the scenarios that probe how the engine treats a
// hostile or unusual caller.
func hardeningHelper(op string, rest []string, res map[string]string) {
	switch op {
	case "mark":
		res["ran"] = "1"
	case "undumpable":
		unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
		// The results file is written after the scenario, which needs the
		// supervisor to read the process again.
		defer unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0)
		exe, _ := os.Executable()
		switch rest[0] {
		case "open":
			fd, err := unix.Open(rest[1], unix.O_RDONLY, 0)
			res["errno"] = errName(err)
			unix.Close(fd)
		case "exec":
			res["errno"] = errName(syscall.Exec(exe, []string{exe, helperMarker, "mark", rest[1]}, os.Environ()))
		}
	case "exec-fd":
		res["errno"] = errName(execViaFD(rest[0], rest[1], rest[2]))
	case "open-flags":
		fd, err := unix.Open(rest[0], parseFlags(rest[1]), 0o644)
		res["errno"] = errName(err)
		if err == nil {
			fl, _ := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
			res["nonblock"] = strconv.Itoa(fl & unix.O_NONBLOCK / unix.O_NONBLOCK)
		}
	case "unlink-fd":
		dfd, _ := unix.Open(rest[0], unix.O_RDONLY|unix.O_DIRECTORY, 0)
		prefix := map[string]string{"devfd": "/dev/fd/", "procself": "/proc/self/fd/"}[rest[2]]
		res["errno"] = errName(unix.Unlink(prefix + strconv.Itoa(dfd) + "/" + rest[1]))
	case "clone":
		_, _, e := unix.Syscall6(unix.SYS_CLONE, unix.CLONE_PARENT|uintptr(unix.SIGCHLD), 0, 0, 0, 0, 0)
		res["clone_parent"] = errName(e)
		_, _, e = unix.Syscall(unix.SYS_CLONE3, 0, 0, 0)
		res["clone3"] = errName(e)
	case "open-storm":
		const workers, opens = 8, 400
		var wrong atomic.Int64
		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range opens {
					if readVia(unix.Open(rest[0], unix.O_RDONLY, 0)) != rest[1] {
						wrong.Add(1)
					}
				}
			}()
		}
		wg.Wait()
		res["wrong"] = strconv.FormatInt(wrong.Load(), 10)
	case "signal":
		pid, _ := strconv.Atoi(rest[0])
		res["outside"] = errName(unix.Kill(pid, unix.SIGWINCH))
		res["self"] = errName(unix.Kill(os.Getpid(), unix.SIGWINCH))
	}
}

// execViaFD executes the test binary as the helper op "mark", naming the
// program through a descriptor, and returns the error when the exec fails.
func execViaFD(mode, out, dir string) error {
	exe, _ := os.Executable()
	argv := []string{exe, helperMarker, "mark", out}
	prog, err := os.ReadFile(exe)
	if err != nil {
		return err
	}
	var fd int
	switch mode {
	case "memfd", "deleted":
		var w int
		path := ""
		if mode == "memfd" {
			w, err = unix.MemfdCreate("pin", 0)
		} else {
			path = dir + "/prog.deleted"
			w, err = unix.Open(path, unix.O_CREAT|unix.O_WRONLY, 0o755)
		}
		if err != nil {
			return err
		}
		if _, err = unix.Write(w, prog); err != nil {
			return err
		}
		// A descriptor open for writing makes the exec fail with ETXTBSY.
		if fd, err = unix.Open("/proc/self/fd/"+strconv.Itoa(w), unix.O_RDONLY, 0); err != nil {
			return err
		}
		unix.Close(w)
		if path != "" {
			unix.Unlink(path)
		}
	default:
		if fd, err = unix.Open(exe, unix.O_RDONLY, 0); err != nil {
			return err
		}
	}
	switch mode {
	case "procself":
		return unix.Exec("/proc/self/fd/"+strconv.Itoa(fd), argv, os.Environ())
	case "devfd":
		return unix.Exec("/dev/fd/"+strconv.Itoa(fd), argv, os.Environ())
	}
	return execveat(fd, argv)
}

func execveat(fd int, argv []string) error {
	empty, _ := unix.BytePtrFromString("")
	av, err := syscall.SlicePtrFromStrings(argv)
	if err != nil {
		return err
	}
	ev, err := syscall.SlicePtrFromStrings(os.Environ())
	if err != nil {
		return err
	}
	_, _, e := unix.Syscall6(unix.SYS_EXECVEAT, uintptr(fd), uintptr(unsafe.Pointer(empty)),
		uintptr(unsafe.Pointer(&av[0])), uintptr(unsafe.Pointer(&ev[0])), unix.AT_EMPTY_PATH, 0)
	return e
}
