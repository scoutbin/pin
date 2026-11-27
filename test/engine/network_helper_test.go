//go:build linux

package engine_test

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

func inet4(s string) *unix.SockaddrInet4 {
	ap := netip.MustParseAddrPort(s)
	return &unix.SockaddrInet4{Port: int(ap.Port()), Addr: ap.Addr().As4()}
}

func dnsQuery(id uint16, name string, qtype uint16) []byte {
	b := binary.BigEndian.AppendUint16(nil, id)
	b = append(b, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0)
	b = append(b, encodeName(name)...)
	b = binary.BigEndian.AppendUint16(b, qtype)
	return binary.BigEndian.AppendUint16(b, 1)
}

func encodeName(name string) []byte {
	var b []byte
	for _, l := range strings.Split(name, ".") {
		b = append(append(b, byte(len(l))), l...)
	}
	return append(b, 0)
}

func waitReadable(fd int) bool {
	r, _ := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 3000)
	return r > 0
}

// networkHelper runs the network scenarios of the helper program.
func networkHelper(op string, rest []string, res map[string]string) {
	switch op {
	case "tcp":
		typ := unix.SOCK_STREAM
		if rest[1] == "nonblock" {
			typ |= unix.SOCK_NONBLOCK
		}
		fd, _ := unix.Socket(unix.AF_INET, typ, 0)
		err := unix.Connect(fd, inet4(rest[0]))
		res["errno"] = errName(err)
		if err == unix.EINPROGRESS {
			unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}, 3000)
			v, _ := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
			res["soerror"] = errName(unix.Errno(v))
		}
	case "unix":
		fd, _ := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		res["errno"] = errName(unix.Connect(fd, &unix.SockaddrUnix{Name: rest[0]}))
	case "udp":
		dest, mode, payload := inet4(rest[0]), rest[1], []byte(rest[2])
		fd, _ := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
		var err error
		if mode != "sendto" {
			res["connect"] = errName(unix.Connect(fd, dest))
		}
		for range 2 {
			switch mode {
			case "send":
				err = unix.Sendto(fd, payload, 0, nil)
			case "sendto":
				err = unix.Sendto(fd, payload, 0, dest)
			}
		}
		if mode != "probe" {
			res["errno"] = errName(err)
		}
	case "resolve":
		resolveAndConnect(rest, res)
	case "rebind":
		for _, key := range []string{"first", "second"} {
			fd, _ := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
			res[key] = errName(unix.Bind(fd, inet4(rest[0])))
			unix.Listen(fd, 1)
			unix.Close(fd)
		}
	case "sockflags":
		typ := unix.SOCK_DGRAM
		if rest[0] == "1" {
			typ |= unix.SOCK_NONBLOCK
		}
		if rest[1] == "1" {
			typ |= unix.SOCK_CLOEXEC
		}
		fd, _ := unix.Socket(unix.AF_INET, typ, 0)
		fl, _ := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		res["nonblock"] = strconv.Itoa(fl & unix.O_NONBLOCK / unix.O_NONBLOCK)
		res["cloexec"] = strconv.Itoa(fdFlags(fd) & unix.FD_CLOEXEC)
	case "many":
		count, _ := strconv.Atoi(rest[1])
		var fds []int
		for range count {
			fd, _ := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
			fds = append(fds, fd)
		}
		res["first"] = errName(unix.Connect(fds[0], inet4(rest[0])))
		res["last"] = errName(unix.Connect(fds[len(fds)-1], inet4(rest[0])))
	default:
		hardeningHelper(op, rest, res)
	}
}

// resolveAndConnect sends the DNS queries itself, connects to the address in
// the reply and then to an address that was never resolved.
func resolveAndConnect(rest []string, res map[string]string) {
	resolver, name, mode, port, other := inet4(rest[0]), rest[1], rest[2], rest[3], rest[4]
	fd, _ := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	a, aaaa := dnsQuery(1, name, 1), dnsQuery(2, name, 28)
	replies := 1
	switch mode {
	case "sendto":
		unix.Sendto(fd, a, 0, resolver)
	case "connected":
		unix.Connect(fd, resolver)
		unix.Sendto(fd, a, 0, nil)
	case "sendmmsg":
		unix.Connect(fd, resolver)
		var iov [2]unix.Iovec
		var msgs [2]unix.Mmsghdr
		for i, q := range [][]byte{a, aaaa} {
			iov[i].Base = &q[0]
			iov[i].SetLen(len(q))
			msgs[i].Hdr.Iov = &iov[i]
			msgs[i].Hdr.SetIovlen(1)
		}
		n, _, e := unix.Syscall6(unix.SYS_SENDMMSG, uintptr(fd), uintptr(unsafe.Pointer(&msgs[0])), 2, 0, 0, 0)
		res["sent"] = strconv.Itoa(int(n))
		res["errno"] = errName(e)
		res["msglen"] = strconv.Itoa(int(msgs[0].Len)) + "," + strconv.Itoa(int(msgs[1].Len))
		replies = 2
	}
	buf := make([]byte, 512)
	for range replies {
		if !waitReadable(fd) {
			return
		}
		n, _, _ := unix.Recvfrom(fd, buf, 0)
		if n >= 16 && binary.BigEndian.Uint16(buf) == 1 {
			ip := netip.AddrFrom4([4]byte(buf[n-4 : n]))
			res["ip"] = ip.String()
		}
	}
	for i, ip := range []string{res["ip"], other} {
		tcp, _ := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
		res["connect"+strconv.Itoa(i)] = errName(unix.Connect(tcp, inet4(ip+":"+port)))
	}
}
