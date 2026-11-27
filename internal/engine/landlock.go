//go:build linux && (amd64 || arm64)

package engine

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	llVersionFlag = 1 << 0
	llRuleBeneath = 1
	llRuleNetPort = 2

	llWriteFile  = 1 << 1
	llRemoveDir  = 1 << 4
	llRemoveFile = 1 << 5
	llMakeFirst  = 1 << 6 // char, dir, reg, sock, fifo, block, sym occupy bits 6 to 12
	llMakeLast   = 1 << 12
	llRefer      = 1 << 13
	llTruncate   = 1 << 14
	llConnectTCP = 1 << 1

	abiRefer    = 2
	abiTruncate = 3
	abiNet      = 4
	abiScope    = 6

	llScopeSignal = 1 << 1

	dnsPort = 53
)

var omitWrites = []string{"/dev/null", "/dev/tty", "/dev/random", "/dev/urandom"}

func landlockABI() int {
	v, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, llVersionFlag)
	if e != 0 {
		return 0
	}
	return int(v)
}

func requiredABI(b *Bound) int {
	if b.AnyPort {
		return 1
	}
	return abiNet
}

func writeRights(abi int) (dirs, files uint64) {
	for bit := uint64(llMakeFirst); bit <= llMakeLast; bit <<= 1 {
		dirs |= bit
	}
	dirs |= llWriteFile | llRemoveDir | llRemoveFile
	files = llWriteFile
	if abi >= abiRefer {
		dirs |= llRefer
	}
	if abi >= abiTruncate {
		dirs |= llTruncate
		files |= llTruncate
	}
	return dirs, files
}

// newRuleset builds the Landlock ruleset for b and returns its descriptor.
func newRuleset(b *Bound, tmp string, abi int) (int, error) {
	dirs, files := writeRights(abi)
	var attr [24]byte
	binary.NativeEndian.PutUint64(attr[:], dirs)
	size := 8
	if !b.AnyPort {
		binary.NativeEndian.PutUint64(attr[8:], llConnectTCP)
		size = 16
	}
	if abi >= abiScope {
		binary.NativeEndian.PutUint64(attr[16:], llScopeSignal)
		size = 24
	}
	fd, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr[0])), uintptr(size), 0)
	if e != 0 {
		return -1, e
	}
	rs := int(fd)
	allow := func(p string) error {
		entry, root := p, b.rootOf(p)
		for levels := 0; ; levels++ {
			f, err := unix.Open(p, unix.O_PATH|unix.O_CLOEXEC, 0)
			if err == nil {
				defer unix.Close(f)
				var st unix.Stat_t
				if err := unix.Fstat(f, &st); err != nil {
					return err
				}
				rights := dirs
				if st.Mode&unix.S_IFMT != unix.S_IFDIR {
					rights = files
				}
				var rule [12]byte
				binary.NativeEndian.PutUint64(rule[:], rights)
				binary.NativeEndian.PutUint32(rule[8:], uint32(f))
				if _, _, e := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(rs), llRuleBeneath, uintptr(unsafe.Pointer(&rule[0])), 0, 0, 0); e != 0 {
					return fmt.Errorf("allow %s: %w", p, e)
				}
				return nil
			}
			if !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("allow %s: %w", p, err)
			}
			parent := filepath.Dir(p)
			if parent == "/" || parent == p || (root == "" && levels >= 1) || (root != "" && !under(parent, root)) {
				return fmt.Errorf("%w: %s has no existing ancestor to bound it", ErrBound, entry)
			}
			p = parent
		}
	}
	paths := append(append([]string{tmp}, omitWrites...), b.Writes...)
	for _, p := range paths {
		if err := allow(p); err != nil {
			unix.Close(rs)
			return -1, err
		}
	}
	if !b.AnyPort {
		for _, port := range append([]uint16{dnsPort}, b.TCPPorts...) {
			var rule [16]byte
			binary.NativeEndian.PutUint64(rule[:], llConnectTCP)
			binary.NativeEndian.PutUint64(rule[8:], uint64(port))
			if _, _, e := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(rs), llRuleNetPort, uintptr(unsafe.Pointer(&rule[0])), 0, 0, 0); e != 0 {
				unix.Close(rs)
				return -1, fmt.Errorf("allow port %d: %w", port, e)
			}
		}
	}
	return rs, nil
}

func under(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }

// rootOf returns the most specific root that contains p, or "".
func (b *Bound) rootOf(p string) string {
	best := ""
	for _, r := range b.Roots {
		if r = filepath.Clean(r); r != "/" && under(p, r) && len(r) > len(best) {
			best = r
		}
	}
	return best
}

// restrictSelf confines the calling thread, which must stay locked to it.
func restrictSelf(rs int) error {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	if _, _, e := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(rs), 0, 0); e != 0 {
		return e
	}
	return nil
}

// confined runs functions on threads restricted by the same ruleset as the
// command, so descriptors the supervisor opens on its behalf cannot exceed the
// bound.
type confined struct{ jobs chan func() }

func newConfined(rs, workers int) (*confined, error) {
	c := &confined{jobs: make(chan func())}
	ready := make(chan error, workers)
	for range workers {
		go func() {
			runtime.LockOSThread()
			err := restrictSelf(rs)
			ready <- err
			if err != nil {
				return
			}
			for job := range c.jobs {
				job()
			}
		}()
	}
	for range workers {
		if err := <-ready; err != nil {
			close(c.jobs)
			return nil, err
		}
	}
	return c, nil
}

func (c *confined) do(fn func() (int, error)) (fd int, err error) {
	done := make(chan struct{})
	c.jobs <- func() { fd, err = fn(); close(done) }
	<-done
	return fd, err
}

func (c *confined) close() { close(c.jobs) }
