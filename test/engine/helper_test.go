//go:build linux

package engine_test

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const helperMarker = "__helper"

// helperMain is a program the engine runs in the tests. It performs one
// syscall scenario and writes key=value results to the file named by args[1].
func helperMain(args []string) int {
	op, out, rest := args[0], args[1], args[2:]
	res := map[string]string{}
	switch op {
	case "exit":
		n, _ := strconv.Atoi(rest[0])
		return n
	case "open-rel":
		os.Chdir(rest[0])
		res["content"] = readVia(unix.Open(rest[1], unix.O_RDONLY, 0))
	case "open-dirfd":
		dfd, _ := unix.Open(rest[0], unix.O_RDONLY|unix.O_DIRECTORY, 0)
		res["content"] = readVia(unix.Openat(dfd, rest[1], unix.O_RDONLY, 0))
	case "open-self":
		runtime.LockOSThread()
		res["pid"] = strconv.Itoa(os.Getpid())
		res["statuspid"] = statusField("/proc/self/status", "Tgid:")
		res["tid"] = strconv.Itoa(unix.Gettid())
		res["threadtid"] = statusField("/proc/thread-self/status", "Pid:")
	case "open-devfd":
		fd, _ := unix.Open(rest[0], unix.O_RDONLY, 0)
		res["content"] = readVia(unix.Open("/dev/fd/"+strconv.Itoa(fd), unix.O_RDONLY, 0))
	case "umask-create":
		umask, _ := strconv.ParseUint(rest[1], 8, 32)
		unix.Umask(int(umask))
		fd, err := unix.Open(rest[0], unix.O_CREAT|unix.O_WRONLY, 0o666)
		res["errno"] = errName(err)
		if err == nil {
			var st unix.Stat_t
			unix.Fstat(fd, &st)
			res["mode"] = strconv.FormatUint(uint64(st.Mode&0o777), 8)
		}
	case "cloexec":
		fd, _ := unix.Open(rest[0], unix.O_RDONLY|unix.O_CLOEXEC, 0)
		res["cloexec"] = strconv.Itoa(fdFlags(fd) & unix.FD_CLOEXEC)
		fd, _ = unix.Open(rest[0], unix.O_RDONLY, 0)
		res["plain"] = strconv.Itoa(fdFlags(fd) & unix.FD_CLOEXEC)
	case "open":
		fd, err := unix.Open(rest[0], parseFlags(rest[1]), 0o644)
		res["errno"] = errName(err)
		if err == nil {
			unix.Close(fd)
		}
	case "openat":
		dfd, _ := unix.Open(rest[0], unix.O_RDONLY|unix.O_DIRECTORY, 0)
		fd, err := unix.Openat(dfd, rest[1], parseFlags(rest[2]), 0)
		res["errno"] = errName(err)
		if err == nil {
			unix.Close(fd)
		}
	case "excl":
		fd, err := unix.Open(rest[0], unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY, 0o644)
		res["first"] = errName(err)
		unix.Close(fd)
		_, err = unix.Open(rest[0], unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY, 0o644)
		res["second"] = errName(err)
	case "beneath":
		dfd, _ := unix.Open(rest[0], unix.O_RDONLY|unix.O_DIRECTORY, 0)
		how := &unix.OpenHow{Flags: unix.O_RDONLY, Resolve: unix.RESOLVE_BENEATH}
		_, err := unix.Openat2(dfd, rest[1], how)
		res["inside"] = errName(err)
		_, err = unix.Openat2(dfd, "../"+rest[1], how)
		res["escape"] = errName(err)
	case "uring":
		_, _, e := unix.Syscall(unix.SYS_IO_URING_SETUP, 8, 0, 0)
		res["errno"] = errName(e)
	case "bench":
		benchHelper(rest[0], rest[1], rest[2])
	default:
		networkHelper(op, rest, res)
	}
	var sb strings.Builder
	for k, v := range res {
		fmt.Fprintf(&sb, "%s=%s\n", k, v)
	}
	os.WriteFile(out, []byte(sb.String()), 0o644)
	return 0
}

func errName(err error) string {
	if err == nil || err == syscall.Errno(0) {
		return "ok"
	}
	if e, ok := err.(syscall.Errno); ok {
		return unix.ErrnoName(e)
	}
	return err.Error()
}

func readVia(fd int, err error) string {
	if err != nil {
		return "error:" + errName(err)
	}
	defer unix.Close(fd)
	buf := make([]byte, 64)
	n, _ := unix.Read(fd, buf)
	return strings.TrimSpace(string(buf[:max(n, 0)]))
}

func statusField(path, key string) string {
	b, _ := os.ReadFile(path)
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, key); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func fdFlags(fd int) int {
	v, _, _ := unix.Syscall(unix.SYS_FCNTL, uintptr(fd), unix.F_GETFD, 0)
	return int(v)
}

func parseFlags(s string) int {
	names := map[string]int{
		"rdonly": unix.O_RDONLY, "wronly": unix.O_WRONLY, "rdwr": unix.O_RDWR, "creat": unix.O_CREAT,
		"trunc": unix.O_TRUNC, "tmpfile": unix.O_TMPFILE, "nonblock": unix.O_NONBLOCK,
		"nofollow": unix.O_NOFOLLOW, "directory": unix.O_DIRECTORY,
	}
	var f int
	for _, p := range strings.Split(s, ",") {
		f |= names[p]
	}
	return f
}
