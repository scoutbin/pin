//go:build linux && (amd64 || arm64)

package engine

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/scoutbin/pin/internal/event"
)

const (
	openHowSize = 24
	maxHowSize  = 4096

	resolveInRoot = 0x10

	// validOpenFlags are the flags open(2) keeps; it drops the rest silently
	// where openat2(2) rejects them.
	validOpenFlags = unix.O_ACCMODE | unix.O_CREAT | unix.O_EXCL | unix.O_NOCTTY | unix.O_TRUNC | unix.O_APPEND | unix.O_NONBLOCK |
		unix.O_DSYNC | unix.O_SYNC | unix.O_ASYNC | unix.O_DIRECT | unix.O_LARGEFILE | unix.O_DIRECTORY | unix.O_NOFOLLOW |
		unix.O_NOATIME | unix.O_CLOEXEC | unix.O_PATH | unix.O_TMPFILE

	fifoPoll = 20 * time.Millisecond
)

type openArgs struct {
	flags, mode, resolve uint64
	how                  bool
}

func (a openArgs) creates() bool {
	return a.flags&unix.O_CREAT != 0 || a.flags&unix.O_TMPFILE == unix.O_TMPFILE
}

func (a openArgs) writes() bool {
	if a.flags&unix.O_PATH != 0 {
		return false
	}
	return a.flags&unix.O_ACCMODE != unix.O_RDONLY || a.flags&(unix.O_CREAT|unix.O_TRUNC|unix.O_APPEND) != 0 || a.creates()
}

func (c *call) openArgs() (openArgs, error) {
	sp := c.spec
	var a openArgs
	switch {
	case sp.size != none:
		size := int(c.arg(sp.size))
		if size < openHowSize {
			return a, unix.EINVAL
		}
		if size > maxHowSize {
			return a, unix.E2BIG
		}
		b, err := readMem(int(c.n.Pid), c.arg(sp.flags), size)
		if err != nil {
			return a, err
		}
		if len(b) < size {
			return a, unix.EFAULT
		}
		for _, x := range b[openHowSize:] {
			if x != 0 {
				return a, unix.E2BIG
			}
		}
		a.how = true
		a.flags = binary.NativeEndian.Uint64(b)
		a.mode = binary.NativeEndian.Uint64(b[8:])
		a.resolve = binary.NativeEndian.Uint64(b[16:])
	case sp.flags != none:
		a.flags = uint64(uint32(c.arg(sp.flags)))
		a.mode = uint64(uint32(c.arg(sp.mode)))
	default:
		a.flags = uint64(sp.implied)
		a.mode = uint64(uint32(c.arg(sp.mode)))
	}
	return a, nil
}

func errnoOf(err error) unix.Errno {
	if err == nil {
		return 0
	}
	var e unix.Errno
	if errors.As(err, &e) {
		return e
	}
	return unix.EIO
}

// ownProc reports whether p lies under the /proc entry of a supervisor task.
func ownProc(p string) bool {
	rest, ok := strings.CutPrefix(p, "/proc/")
	if !ok {
		return false
	}
	id, _, _ := strings.Cut(rest, "/")
	if _, err := strconv.Atoi(id); err != nil {
		return false
	}
	_, err := os.Stat("/proc/self/task/" + id)
	return err == nil
}

// probe resolves the path of an open without side effects and returns a
// descriptor that pins what it found. For a path that does not exist yet and
// is to be created it pins the parent directory instead and returns the leaf.
func probe(base int, raw string, a openArgs, resolve uint64) (fd int, real, leaf string, err error) {
	how := &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC | a.flags&(unix.O_NOFOLLOW|unix.O_DIRECTORY), Resolve: resolve}
	if fd, err = unix.Openat2(base, raw, how); err == nil {
		return fd, fdPath(fd), "", nil
	}
	if errnoOf(err) != unix.ENOENT || a.flags&unix.O_CREAT == 0 {
		return -1, "", "", err
	}
	dir, leaf := filepath.Split(raw)
	if leaf == "" {
		return -1, "", "", unix.EISDIR
	}
	if dir == "" {
		dir = "."
	}
	how.Flags = unix.O_PATH | unix.O_CLOEXEC | unix.O_DIRECTORY
	if fd, err = unix.Openat2(base, dir, how); err != nil {
		return -1, "", "", err
	}
	return fd, filepath.Join(fdPath(fd), leaf), leaf, nil
}

// handleOpen performs the open in the supervisor and injects the descriptor.
// The path is resolved and checked without side effects first, and the open
// then acts on what was resolved, so a denied open never creates or truncates
// anything and the checked object is the opened one.
func handleOpen(c *call) {
	sp := c.spec
	raw, err := c.readString(c.arg(sp.src.path))
	if err != nil {
		c.unreadable(err)
		return
	}
	if raw == "" {
		c.fail(unix.ENOENT)
		return
	}
	a, err := c.openArgs()
	if err != nil {
		c.unreadable(err)
		return
	}
	raw = c.procPath(raw)
	rootBound := a.how && a.resolve&(resolveInRoot|unix.RESOLVE_BENEATH) != 0
	needBase := !filepath.IsAbs(raw) || (a.how && a.resolve&resolveInRoot != 0)
	base, basePath := unix.AT_FDCWD, ""
	if needBase {
		link := "/proc/" + strconv.Itoa(c.t.tid) + "/cwd"
		if sp.src.dirfd != none && int32(c.arg(sp.src.dirfd)) != unix.AT_FDCWD {
			link = "/proc/" + strconv.Itoa(c.t.tid) + "/fd/" + strconv.Itoa(int(int32(c.arg(sp.src.dirfd))))
		}
		base, err = unix.Open(link, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		switch errnoOf(err) {
		case 0:
			defer unix.Close(base)
			basePath = fdPath(base)
		case unix.ENOENT, unix.ENXIO:
			c.fail(unix.EBADF)
			return
		case unix.ENOTDIR:
			c.fail(unix.ENOTDIR)
			return
		default:
			c.degrade()
			return
		}
	}
	lex := filepath.Clean(raw)
	if !filepath.IsAbs(raw) {
		lex = filepath.Join(basePath, raw)
	}
	// A relative path can reach a pid alias such as /proc/self, which the
	// supervisor would resolve to itself.
	if mapped := c.procPath(lex); mapped != lex {
		if rootBound {
			c.fail(unix.EACCES)
			return
		}
		raw, lex, base = mapped, mapped, unix.AT_FDCWD
	}
	if ownProc(lex) {
		c.fail(unix.EACCES)
		return
	}
	if !c.alive() {
		return
	}
	kind := event.Read
	if a.writes() {
		kind = event.Write
	}
	resolve := a.resolve
	if !c.ownTask(lex) {
		resolve |= unix.RESOLVE_NO_MAGICLINKS
	}
	chk, real, leaf, err := probe(base, raw, a, resolve)
	if err != nil {
		c.fail(errnoOf(err))
		return
	}
	defer unix.Close(chk)
	if ownProc(real) {
		c.fail(unix.EACCES)
		return
	}
	// An open that fails on its own is answered without a check or an event,
	// as the unmonitored modes only see opens that succeed.
	ev := c.newEvent(kind, lex)
	if !c.s.check(&ev) {
		c.deny()
		return
	}
	if filepath.IsAbs(real) && real != lex {
		ev.Path = real
		if !c.s.check(&ev) {
			c.deny()
			return
		}
	}

	var st unix.Stat_t
	if err := unix.Fstat(chk, &st); err != nil {
		c.fail(errnoOf(err))
		return
	}
	if a.creates() {
		a.mode = a.mode &^ uint64(c.t.umask) & 0o7777
	}
	fifo := st.Mode&unix.S_IFMT == unix.S_IFIFO
	// A FIFO or device could hold the supervisor in open(2), so it is opened
	// nonblocking and the blocking behaviour is restored on the injected fd.
	soft := leaf == "" && (fifo || st.Mode&unix.S_IFMT == unix.S_IFCHR) && a.flags&(unix.O_NONBLOCK|unix.O_PATH) == 0
	if leaf == "" && a.flags&unix.O_CREAT != 0 && a.flags&unix.O_EXCL != 0 {
		c.fail(unix.EEXIST)
		return
	}
	open := func() (int, error) {
		flags := a.flags | unix.O_CLOEXEC | unix.O_NOCTTY
		if soft {
			flags |= unix.O_NONBLOCK
		}
		if leaf != "" {
			return unix.Openat2(chk, leaf, &unix.OpenHow{Flags: flags & validOpenFlags, Mode: a.mode, Resolve: unix.RESOLVE_NO_SYMLINKS})
		}
		flags &^= unix.O_CREAT
		// chk was resolved with O_NOFOLLOW already. Reopening it through its
		// magic link with the flag fails for anything but a symlink, which keeps
		// the flag so the kernel refuses it as it would the original open.
		if st.Mode&unix.S_IFMT != unix.S_IFLNK {
			flags &^= unix.O_NOFOLLOW
		}
		link := "/proc/self/fd/" + strconv.Itoa(chk)
		if a.how {
			return unix.Openat2(unix.AT_FDCWD, link, &unix.OpenHow{Flags: flags})
		}
		return unix.Openat(unix.AT_FDCWD, link, int(flags), 0)
	}
	var fd int
	for {
		if c.s.pool != nil && kind == event.Write {
			fd, err = c.s.pool.do(open)
		} else {
			fd, err = open()
		}
		if !(soft && errnoOf(err) == unix.ENXIO) {
			break
		}
		time.Sleep(fifoPoll)
		if !c.alive() {
			return
		}
	}
	if err != nil {
		c.fail(errnoOf(err))
		return
	}
	defer unix.Close(fd)
	if a.flags&unix.O_TMPFILE == unix.O_TMPFILE {
		ev.Path = fdPath(fd)
	}
	if soft && !c.settle(fd, fifo && a.flags&unix.O_ACCMODE == unix.O_RDONLY) {
		return
	}
	add := addfd{ID: c.n.ID, Flags: addfdSend, SrcFD: uint32(fd)}
	if a.flags&unix.O_CLOEXEC != 0 {
		add.NewFlags = unix.O_CLOEXEC
	}
	var injected error
	c.s.report(func() error {
		injected = ioctl(c.s.lfd, ioctlAddfd, unsafe.Pointer(&add))
		return injected
	}, ev)
	if injected != nil && injected != unix.ENOENT {
		c.fail(errnoOf(injected))
	}
}

// settle gives back the blocking behaviour of a descriptor that was opened
// nonblocking so the supervisor could not be held up. A reader of a FIFO first
// waits, as a blocking open would, until a writer has come. It returns false
// when the call ended meanwhile.
func (c *call) settle(fd int, reader bool) bool {
	for reader {
		if n, _ := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, int(fifoPoll.Milliseconds())); n > 0 {
			break
		}
		if !c.alive() {
			return false
		}
	}
	fl, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if err == nil {
		unix.FcntlInt(uintptr(fd), unix.F_SETFL, fl&^unix.O_NONBLOCK)
	}
	return true
}

func fdPath(fd int) string {
	p, _ := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
	return p
}
