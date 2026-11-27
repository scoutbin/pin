//go:build linux && (amd64 || arm64)

package engine

import (
	"container/list"
	"encoding/binary"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/scoutbin/pin/internal/event"
)

const (
	maxCopies   = 4096
	dnsWait     = 5 * time.Second
	maxSockaddr = 128
	maxIovecs   = 16
	maxMmsg     = 1024
	msghdrSize  = 56
	mmsghdrSize = 64
	mmsgLenOff  = 56

	protoTCP = "tcp"
	protoUDP = "udp"
)

// sockCopy is the supervisor's descriptor for a socket it created for the
// command. It shares the file description with the command's descriptor, so a
// connect or send performed on it is the command's own.
type sockCopy struct {
	proto   string
	fd      int // -1 once closed
	refs    int // handlers using fd right now
	closing bool
	elem    *list.Element

	mu   sync.Mutex // guards peer and serialises DNS exchanges
	peer netip.AddrPort
}

// network holds what the supervisor knows about the sockets of the tree. A
// held copy keeps a socket's resources after the command closed it, so copies
// are dropped as soon as they stop being needed and their number is bounded.
type network struct {
	resolvers map[netip.AddrPort]bool

	mu     sync.Mutex
	copies map[uint64]*sockCopy // by socket inode
	lru    *list.List           // inodes, most recently used first
	names  map[netip.Addr]string
	sent   map[netip.AddrPort]bool // UDP destinations already reported

	degraded atomic.Bool // a socket could not be emulated
	racy     atomic.Bool // a connect was observed without a copy
}

func newNetwork(resolvers []netip.AddrPort) *network {
	n := &network{
		resolvers: map[netip.AddrPort]bool{},
		copies:    map[uint64]*sockCopy{},
		lru:       list.New(),
		names:     map[netip.Addr]string{},
		sent:      map[netip.AddrPort]bool{},
	}
	for _, r := range resolvers {
		n.resolvers[netip.AddrPortFrom(r.Addr().Unmap(), r.Port())] = true
	}
	return n
}

// shut closes the descriptor once nothing uses it. The caller holds n.mu.
func (n *network) shut(c *sockCopy) {
	c.closing = true
	if c.refs == 0 && c.fd >= 0 {
		unix.Close(c.fd)
		c.fd = -1
	}
}

func (n *network) add(ino uint64, c *sockCopy) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.forget(ino)
	c.elem = n.lru.PushFront(ino)
	n.copies[ino] = c
	for n.lru.Len() > maxCopies {
		n.forget(n.lru.Back().Value.(uint64))
		n.degraded.Store(true)
	}
}

// forget removes the socket and closes its copy. The caller holds n.mu.
func (n *network) forget(ino uint64) {
	if c := n.copies[ino]; c != nil {
		n.lru.Remove(c.elem)
		delete(n.copies, ino)
		n.shut(c)
	}
}

func (n *network) remove(ino uint64) {
	n.mu.Lock()
	n.forget(ino)
	n.mu.Unlock()
}

// unbind closes the copy of a socket that is being bound, because the copy
// would keep the port bound and keep a listener alive. The entry stays, so a
// later connect is still reported.
func (n *network) unbind(ino uint64) {
	n.mu.Lock()
	if c := n.copies[ino]; c != nil {
		n.shut(c)
	}
	n.mu.Unlock()
}

// acquire returns the copy of the socket, or nil. live is false when its
// descriptor is closed. A non-nil copy must be released.
func (n *network) acquire(ino uint64) (c *sockCopy, live bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if c = n.copies[ino]; c == nil {
		return nil, false
	}
	n.lru.MoveToFront(c.elem)
	if c.closing {
		return c, false
	}
	c.refs++
	return c, true
}

func (n *network) release(c *sockCopy, live bool) {
	if !live {
		return
	}
	n.mu.Lock()
	c.refs--
	if c.closing {
		n.shut(c)
	}
	n.mu.Unlock()
}

func (n *network) closeAll() {
	n.mu.Lock()
	for ino := range n.copies {
		n.forget(ino)
	}
	n.mu.Unlock()
}

func (n *network) host(ip netip.Addr) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.names[ip]
}

func (n *network) learn(name string, ips []netip.Addr) {
	n.mu.Lock()
	for _, ip := range ips {
		n.names[ip] = name
	}
	n.mu.Unlock()
}

// claim reports whether dest is new, so a UDP destination is reported once.
func (n *network) claim(dest netip.AddrPort) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.sent[dest] {
		return false
	}
	n.sent[dest] = true
	return true
}

func (n *network) unclaim(dest netip.AddrPort) {
	n.mu.Lock()
	delete(n.sent, dest)
	n.mu.Unlock()
}

func (c *sockCopy) setPeer(p netip.AddrPort) {
	c.mu.Lock()
	c.peer = p
	c.mu.Unlock()
}

// socketInode returns the inode of the socket behind a descriptor of the
// calling process.
func (c *call) socketInode(fd uint64) (uint64, bool) {
	l, err := os.Readlink("/proc/" + strconv.Itoa(c.t.tid) + "/fd/" + strconv.Itoa(int(int32(fd))))
	if err != nil {
		return 0, false
	}
	s, ok := strings.CutPrefix(l, "socket:[")
	s, ok2 := strings.CutSuffix(s, "]")
	if !ok || !ok2 {
		return 0, false
	}
	ino, err := strconv.ParseUint(s, 10, 64)
	return ino, err == nil
}

// socketCopy returns the copy for a descriptor of the calling process.
func (c *call) socketCopy(fd uint64) (ino uint64, cp *sockCopy, live bool) {
	ino, ok := c.socketInode(fd)
	if !ok {
		return 0, nil, false
	}
	cp, live = c.s.net.acquire(ino)
	return ino, cp, live
}

func (c *call) netEvent(dest netip.AddrPort, proto string) event.Event {
	ev := c.newEvent(event.Connect, "")
	ev.IP, ev.Port, ev.Proto = dest.Addr(), dest.Port(), proto
	ev.Host = c.s.net.host(dest.Addr())
	return ev
}

func socketProto(typ, protocol int) string {
	switch {
	case typ&0xf == unix.SOCK_STREAM && (protocol == 0 || protocol == unix.IPPROTO_TCP || protocol == unix.IPPROTO_MPTCP):
		return protoTCP
	case typ&0xf == unix.SOCK_DGRAM && (protocol == 0 || protocol == unix.IPPROTO_UDP || protocol == unix.IPPROTO_UDPLITE):
		return protoUDP
	}
	return ""
}

// handleSocket creates the socket in the supervisor and injects it, so the
// supervisor holds a copy. When that fails the call proceeds natively and
// connects of that socket are observed racily.
func handleSocket(c *call) {
	n := c.s.net
	domain, typ, protocol := int(int32(c.arg(a0))), int(int32(c.arg(a1))), int(int32(c.arg(a2)))
	proto := socketProto(typ, protocol)
	if proto == "" || !c.alive() {
		c.cont()
		return
	}
	fd, err := unix.Socket(domain, typ|unix.SOCK_CLOEXEC, protocol)
	if err != nil {
		switch errnoOf(err) {
		case unix.EMFILE, unix.ENFILE, unix.ENOMEM, unix.ENOBUFS:
			n.degraded.Store(true)
		}
		c.cont()
		return
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		n.degraded.Store(true)
		c.cont()
		return
	}
	n.add(st.Ino, &sockCopy{proto: proto, fd: fd})
	add := addfd{ID: c.n.ID, Flags: addfdSend, SrcFD: uint32(fd)}
	if typ&unix.SOCK_CLOEXEC != 0 {
		add.NewFlags = unix.O_CLOEXEC
	}
	switch err := ioctl(c.s.lfd, ioctlAddfd, unsafe.Pointer(&add)); err {
	case nil:
	case unix.ENOENT:
		n.remove(st.Ino)
	default:
		n.remove(st.Ino)
		n.degraded.Store(true)
		c.cont()
	}
}

// parseSockaddr decodes an IPv4 or IPv6 address.
func parseSockaddr(b []byte) (netip.AddrPort, bool) {
	if len(b) < 2 {
		return netip.AddrPort{}, false
	}
	switch {
	case binary.NativeEndian.Uint16(b) == unix.AF_INET && len(b) >= unix.SizeofSockaddrInet4:
		ip, _ := netip.AddrFromSlice(b[4:8])
		return netip.AddrPortFrom(ip, binary.BigEndian.Uint16(b[2:])), true
	case binary.NativeEndian.Uint16(b) == unix.AF_INET6 && len(b) >= unix.SizeofSockaddrInet6:
		ip, _ := netip.AddrFromSlice(b[8:24])
		return netip.AddrPortFrom(ip.Unmap(), binary.BigEndian.Uint16(b[2:])), true
	}
	return netip.AddrPort{}, false
}

func connectFD(fd int, sa []byte) error {
	var p unsafe.Pointer
	if len(sa) > 0 {
		p = unsafe.Pointer(&sa[0])
	}
	if _, _, e := unix.Syscall(unix.SYS_CONNECT, uintptr(fd), uintptr(p), uintptr(len(sa))); e != 0 {
		return e
	}
	return nil
}

// handleConnect decides on a copy of the address and connects the supervisor's
// copy of the socket with that same copy, so the checked address is the one
// connected. Sockets without a copy proceed natively.
func handleConnect(c *call) {
	n := c.s.net
	ino, cp, live := c.socketCopy(c.arg(a0))
	if cp == nil {
		c.cont()
		return
	}
	defer n.release(cp, live)
	alen := int(uint32(c.arg(a2)))
	if alen > maxSockaddr {
		c.fail(unix.EINVAL)
		return
	}
	sa, err := readMem(int(c.n.Pid), c.arg(a1), alen)
	if err != nil {
		c.unreadable(err)
		return
	}
	if len(sa) < alen {
		c.fail(unix.EFAULT)
		return
	}
	dest, inet := parseSockaddr(sa)
	tcp := cp.proto == protoTCP
	if !c.alive() {
		return
	}
	var evs []event.Event
	claimed := false
	if inet && !n.resolvers[dest] {
		switch {
		case tcp:
			ev := c.netEvent(dest, protoTCP)
			if !c.s.decide(&ev) {
				c.s.report(c.sendDeny, ev)
				return
			}
			evs = append(evs, ev)
		case c.enforcing() && dest.Port() != 0:
			// A connected socket sends without naming the destination again,
			// so it is decided here; the send is then reported once.
			ev := c.netEvent(dest, protoUDP)
			if !c.s.decide(&ev) {
				c.s.report(c.sendDeny, ev)
				return
			}
			if n.claim(dest) {
				claimed = true
				evs = append(evs, ev)
			}
		}
	}
	if !live {
		n.racy.Store(true)
		if c.s.report(c.sendCont, evs...) != nil && claimed {
			n.unclaim(dest)
		}
		return
	}
	run := func() (int, error) { return 0, connectFD(cp.fd, sa) }
	if c.s.connPool != nil {
		_, err = c.s.connPool.do(run)
	} else {
		_, err = run()
	}
	errno := errnoOf(err)
	switch {
	case tcp && (errno == 0 || errno == unix.EINPROGRESS):
		n.remove(ino)
	case !tcp && errno == 0:
		cp.setPeer(dest)
	}
	if c.s.report(func() error { return c.s.send(c.n.ID, 0, errno, 0) }, evs...) != nil && claimed {
		n.unclaim(dest)
	}
}

func handleBind(c *call) {
	if ino, ok := c.socketInode(c.arg(a0)); ok {
		c.s.net.unbind(ino)
	}
	c.cont()
}

// datagram is one message of a send call as the command described it.
type datagram struct {
	to       []byte // destination as given, nil for the socket's peer
	base, n  uint64 // the payload buffer, or the iovec array when vectored
	vectored bool
	control  uint64
}

func (c *call) readTo(addr, n uint64) ([]byte, bool) {
	if addr == 0 || n == 0 {
		return nil, true
	}
	b, err := readMem(int(c.n.Pid), addr, int(min(n, maxSockaddr)))
	return b, err == nil
}

func (c *call) message(h []byte) (datagram, bool) {
	to, ok := c.readTo(binary.NativeEndian.Uint64(h), uint64(binary.NativeEndian.Uint32(h[8:])))
	return datagram{
		to: to, base: binary.NativeEndian.Uint64(h[16:]), n: binary.NativeEndian.Uint64(h[24:]),
		vectored: true, control: binary.NativeEndian.Uint64(h[40:]),
	}, ok
}

// datagrams reads the messages of the trapped send call and the flags it
// passed.
func (c *call) datagrams() (dgs []datagram, flags int, ok bool) {
	pid := int(c.n.Pid)
	switch c.n.Nr {
	case unix.SYS_SENDTO:
		to, ok := c.readTo(c.arg(a4), c.arg(a5))
		return []datagram{{to: to, base: c.arg(a1), n: c.arg(a2)}}, int(c.arg(a3)), ok
	case unix.SYS_SENDMSG:
		h, err := readMem(pid, c.arg(a1), msghdrSize)
		if err != nil || len(h) < msghdrSize {
			return nil, 0, false
		}
		d, ok := c.message(h)
		return []datagram{d}, int(c.arg(a2)), ok
	}
	count := int(min(c.arg(a2), maxMmsg))
	h, err := readMem(pid, c.arg(a1), count*mmsghdrSize)
	if err != nil || len(h) < count*mmsghdrSize {
		return nil, 0, false
	}
	for i := range count {
		d, ok := c.message(h[i*mmsghdrSize:])
		if !ok {
			return nil, 0, false
		}
		dgs = append(dgs, d)
	}
	return dgs, int(c.arg(a3)), true
}

// payload reads the data of d when it is small enough to be a DNS query.
func (c *call) payload(d datagram) ([]byte, bool) {
	pid := int(c.n.Pid)
	if !d.vectored {
		b, err := readMem(pid, d.base, int(min(d.n, maxQuery+1)))
		return b, err == nil && uint64(len(b)) == d.n && len(b) <= maxQuery
	}
	if d.n > maxIovecs {
		return nil, false
	}
	vec, err := readMem(pid, d.base, int(d.n)*16)
	if err != nil || len(vec) < int(d.n)*16 {
		return nil, false
	}
	var out []byte
	for i := range int(d.n) {
		base, l := binary.NativeEndian.Uint64(vec[i*16:]), binary.NativeEndian.Uint64(vec[i*16+8:])
		if uint64(len(out))+l > maxQuery {
			return nil, false
		}
		b, err := readMem(pid, base, int(l))
		if err != nil || uint64(len(b)) != l {
			return nil, false
		}
		out = append(out, b...)
	}
	return out, true
}

type resolverQuery struct {
	to   []byte
	data []byte
	dest netip.AddrPort
	q    dnsQuery
}

// handleSend serves sendto, sendmsg and sendmmsg of UDP sockets. Queries to a
// resolver are sent from the copy and their replies read exactly. Any other
// destination is reported once and checked before the kernel sends.
func handleSend(c *call) {
	n := c.s.net
	_, cp, live := c.socketCopy(c.arg(a0))
	if cp == nil {
		c.cont()
		return
	}
	defer n.release(cp, live)
	if cp.proto != protoUDP {
		c.cont()
		return
	}
	dgs, flags, ok := c.datagrams()
	if !ok {
		c.degrade()
		return
	}
	var queries []resolverQuery
	var others []netip.AddrPort
	for _, d := range dgs {
		dest, ok := cp.destination(d.to)
		if !ok {
			continue
		}
		if n.resolvers[dest] && d.control == 0 {
			if p, ok := c.payload(d); ok {
				if q, ok := parseQuery(p); ok {
					queries = append(queries, resolverQuery{d.to, p, dest, q})
					continue
				}
			}
		}
		others = append(others, dest)
	}
	var evs []event.Event
	var claimed []netip.AddrPort
	unclaimAll := func() {
		for _, d := range claimed {
			n.unclaim(d)
		}
	}
	for _, dest := range others {
		if !n.claim(dest) {
			continue
		}
		claimed = append(claimed, dest)
		ev := c.netEvent(dest, protoUDP)
		if !c.alive() {
			unclaimAll()
			return
		}
		if !c.s.decide(&ev) {
			// Released before the caller resumes, so its next send is checked.
			n.unclaim(dest)
			if c.s.report(c.sendDeny, append(evs, ev)...) != nil {
				unclaimAll()
			}
			return
		}
		evs = append(evs, ev)
	}
	if len(others) > 0 || len(queries) != len(dgs) || !live {
		if c.s.report(c.sendCont, evs...) != nil {
			unclaimAll()
		}
		return
	}
	c.answerDNS(cp, queries, flags)
}

// destination is the explicit address, or the peer the socket was connected to.
func (cp *sockCopy) destination(to []byte) (netip.AddrPort, bool) {
	if len(to) > 0 {
		return parseSockaddr(to)
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return cp.peer, cp.peer.IsValid()
}

func sendFD(fd int, data []byte, flags int, to []byte) unix.Errno {
	var dp unsafe.Pointer
	if len(to) > 0 {
		dp = unsafe.Pointer(&to[0])
	}
	_, _, e := unix.Syscall6(unix.SYS_SENDTO, uintptr(fd), uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), uintptr(flags), uintptr(dp), uintptr(len(to)))
	return e
}

// answerDNS sends the queries from the copy, reads the replies without
// consuming them, so the command still receives them, and answers the call.
func (c *call) answerDNS(cp *sockCopy, queries []resolverQuery, flags int) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if !c.alive() {
		return
	}
	unix.SetsockoptInt(cp.fd, unix.SOL_SOCKET, unix.SO_PEEK_OFF, 0)
	defer unix.SetsockoptInt(cp.fd, unix.SOL_SOCKET, unix.SO_PEEK_OFF, -1)
	var errno unix.Errno
	sent := 0
	for _, q := range queries {
		if errno = sendFD(cp.fd, q.data, flags, q.to); errno != 0 {
			break
		}
		sent++
	}
	c.s.net.peekReplies(cp.fd, queries[:sent])
	switch {
	case sent == 0:
		c.fail(errno)
	case c.n.Nr == unix.SYS_SENDMMSG:
		for i, q := range queries[:sent] {
			c.writeMsgLen(i, len(q.data))
		}
		c.s.send(c.n.ID, int64(sent), 0, 0)
	default:
		c.s.send(c.n.ID, int64(len(queries[0].data)), 0, 0)
	}
}

func (c *call) writeMsgLen(i, n int) {
	var b [4]byte
	binary.NativeEndian.PutUint32(b[:], uint32(n))
	local := []unix.Iovec{{Base: &b[0]}}
	local[0].SetLen(len(b))
	unix.ProcessVMWritev(int(c.n.Pid), local, []unix.RemoteIovec{{Base: uintptr(c.arg(a1)) + uintptr(i*mmsghdrSize+mmsgLenOff), Len: len(b)}}, 0)
}

func addrPort(sa unix.Sockaddr) netip.AddrPort {
	switch a := sa.(type) {
	case *unix.SockaddrInet4:
		return netip.AddrPortFrom(netip.AddrFrom4(a.Addr), uint16(a.Port))
	case *unix.SockaddrInet6:
		return netip.AddrPortFrom(netip.AddrFrom16(a.Addr).Unmap(), uint16(a.Port))
	}
	return netip.AddrPort{}
}

// peekReplies reads queued datagrams with MSG_PEEK, which moves the peek
// offset instead of consuming them, until every query has its reply or the
// wait is over. A reply counts only when it comes from the queried server and
// answers the question that was sent.
func (n *network) peekReplies(fd int, pending []resolverQuery) {
	deadline := time.Now().Add(dnsWait)
	buf := make([]byte, 4096)
	peeked := false
	for len(pending) > 0 {
		left := time.Until(deadline)
		if left <= 0 {
			return
		}
		m, from, err := unix.Recvfrom(fd, buf, unix.MSG_PEEK|unix.MSG_DONTWAIT)
		switch err {
		case nil:
		case unix.EINTR:
			continue
		case unix.EAGAIN:
			// Once datagrams have been skipped the socket still polls as
			// readable, so wait by sleeping instead.
			if peeked {
				time.Sleep(2 * time.Millisecond)
			} else if r, _ := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, int(left.Milliseconds())+1); r <= 0 {
				return
			}
			continue
		default:
			return
		}
		peeked = true
		src := addrPort(from)
		for i, p := range pending {
			if p.dest != src {
				continue
			}
			if ips, ok := parseReply(buf[:m], p.q); ok {
				n.learn(p.q.name, ips)
				pending = append(pending[:i:i], pending[i+1:]...)
				break
			}
		}
	}
}
