//go:build linux && amd64

package engine

import (
	"golang.org/x/sys/unix"

	"github.com/scoutbin/pin/internal/event"
)

const (
	auditArch = 0xC000003E
	// rejectNrBit marks x32 syscall numbers, which bypass the syscall table.
	rejectNrBit = 0x40000000
)

func legacySyscalls() map[uint32]*spec {
	return map[uint32]*spec{
		unix.SYS_OPEN:    {handle: handleOpen, src: operand{path: a0}, flags: a1, mode: a2},
		unix.SYS_CREAT:   {handle: handleOpen, src: operand{path: a0}, mode: a1, implied: unix.O_CREAT | unix.O_WRONLY | unix.O_TRUNC},
		unix.SYS_RENAME:  {handle: handleFS, action: event.Move, src: operand{path: a0}, dst: operand{path: a1}},
		unix.SYS_UNLINK:  {handle: handleFS, action: event.Delete, src: operand{path: a0}},
		unix.SYS_RMDIR:   {handle: handleFS, action: event.Delete, src: operand{path: a0}},
		unix.SYS_LINK:    {handle: handleFS, action: event.Write, src: operand{path: a0}, dst: operand{path: a1}, reportDst: true, create: true},
		unix.SYS_SYMLINK: {handle: handleFS, action: event.Write, src: operand{path: a1}, create: true},
	}
}
