//go:build linux && (amd64 || arm64)

package engine

import (
	"maps"
	"slices"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	bpfLoad  = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
	bpfEqual = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
	bpfBits  = unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K
	bpfRet   = unix.BPF_RET | unix.BPF_K

	offsetNr   = 0
	offsetArch = 4
	offsetArg0 = 16 // low word of the first argument; both architectures are little endian
)

func stmt(code uint16, k uint32) unix.SockFilter { return unix.SockFilter{Code: code, K: k} }

func jump(code uint16, k uint32, jt, jf uint8) unix.SockFilter {
	return unix.SockFilter{Code: code, Jt: jt, Jf: jf, K: k}
}

func errnoRet(e unix.Errno) uint32 { return unix.SECCOMP_RET_ERRNO | uint32(e) }

// buildFilter returns a program that notifies the syscalls of the table,
// denies foreign-architecture syscalls, io_uring_setup, clone3 and CLONE_PARENT, and allows the
// rest. Every rule is a self-contained block, so no jump offset depends on the
// number of rules.
func buildFilter(table map[uint32]*spec) []unix.SockFilter {
	f := []unix.SockFilter{
		stmt(bpfLoad, offsetArch),
		jump(bpfEqual, auditArch, 1, 0),
		stmt(bpfRet, errnoRet(unix.ENOSYS)),
		stmt(bpfLoad, offsetNr),
	}
	if rejectNrBit != 0 {
		f = append(f, jump(bpfBits, rejectNrBit, 0, 1), stmt(bpfRet, errnoRet(unix.ENOSYS)))
	}
	rule := func(nr, verdict uint32) {
		f = append(f, jump(bpfEqual, nr, 0, 1), stmt(bpfRet, verdict))
	}
	rule(unix.SYS_IO_URING_SETUP, errnoRet(unix.EPERM))
	// clone3 hides its flags in memory, so it is refused for libc to fall back
	// to clone, and a task cannot be forked into another parent's lineage.
	rule(unix.SYS_CLONE3, errnoRet(unix.ENOSYS))
	f = append(f,
		jump(bpfEqual, unix.SYS_CLONE, 0, 4),
		stmt(bpfLoad, offsetArg0),
		jump(bpfBits, unix.CLONE_PARENT, 0, 1),
		stmt(bpfRet, errnoRet(unix.EPERM)),
		stmt(bpfLoad, offsetNr))
	for _, nr := range slices.Sorted(maps.Keys(table)) {
		if len(table[nr].onlyArg0) == 0 {
			rule(nr, unix.SECCOMP_RET_USER_NOTIF)
			continue
		}
		for _, v := range table[nr].onlyArg0 {
			f = append(f,
				jump(bpfEqual, nr, 0, 4),
				stmt(bpfLoad, offsetArg0),
				jump(bpfEqual, v, 0, 1),
				stmt(bpfRet, unix.SECCOMP_RET_USER_NOTIF),
				stmt(bpfLoad, offsetNr))
		}
	}
	return append(f, stmt(bpfRet, unix.SECCOMP_RET_ALLOW))
}

// installFilter installs the program on the calling thread only and returns
// the notification listener.
func installFilter(f []unix.SockFilter) (int, error) {
	prog := unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]}
	fd, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_NEW_LISTENER, uintptr(unsafe.Pointer(&prog)))
	if e != 0 {
		return -1, e
	}
	return int(fd), nil
}
