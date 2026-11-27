//go:build linux && (amd64 || arm64)

package engine

import (
	"encoding/binary"
	"net/netip"
	"os"
	"strings"
)

const (
	dnsHeader = 12
	maxLabel  = 63
	maxName   = 253
	maxQuery  = 1232

	typeA     = 1
	typeCNAME = 5
	typeAAAA  = 28
	typeOPT   = 41
	classIN   = 1
	flagQR    = 0x8000
)

type dnsQuery struct {
	id   uint16
	name string // lower case, no trailing dot
}

// parseQuery accepts only what a stub resolver sends: a standard query with
// one question, an uncompressed valid name and at most an EDNS record. Anything
// else, such as a TLS ClientHello sent to port 53, is not a DNS query.
func parseQuery(b []byte) (dnsQuery, bool) {
	if len(b) < dnsHeader+5 || len(b) > maxQuery {
		return dnsQuery{}, false
	}
	flags := binary.BigEndian.Uint16(b[2:])
	qd, an, ns, ar := binary.BigEndian.Uint16(b[4:]), binary.BigEndian.Uint16(b[6:]), binary.BigEndian.Uint16(b[8:]), binary.BigEndian.Uint16(b[10:])
	if flags&flagQR != 0 || flags>>11&0xf != 0 || qd != 1 || an != 0 || ns != 0 || ar > 1 {
		return dnsQuery{}, false
	}
	name, off, ok := readName(b, dnsHeader, false)
	if !ok || name == "" || off+4 > len(b) || binary.BigEndian.Uint16(b[off+2:]) != classIN {
		return dnsQuery{}, false
	}
	rest := b[off+4:]
	switch {
	case ar == 0 && len(rest) != 0:
		return dnsQuery{}, false
	case ar == 1 && (len(rest) < 11 || rest[0] != 0 || binary.BigEndian.Uint16(rest[1:]) != typeOPT || len(rest) != 11+int(binary.BigEndian.Uint16(rest[9:]))):
		return dnsQuery{}, false
	}
	return dnsQuery{id: binary.BigEndian.Uint16(b), name: name}, true
}

// parseReply returns the addresses that answer q, following CNAMEs from the
// queried name, and whether b is a well-formed reply to q.
func parseReply(b []byte, q dnsQuery) ([]netip.Addr, bool) {
	if len(b) < dnsHeader || binary.BigEndian.Uint16(b) != q.id || binary.BigEndian.Uint16(b[2:])&flagQR == 0 || binary.BigEndian.Uint16(b[4:]) != 1 {
		return nil, false
	}
	name, off, ok := readName(b, dnsHeader, true)
	if !ok || name != q.name || off+4 > len(b) {
		return nil, false
	}
	off += 4
	names := map[string]bool{q.name: true}
	var ips []netip.Addr
	for range binary.BigEndian.Uint16(b[6:]) {
		owner, o, ok := readName(b, off, true)
		if !ok || o+10 > len(b) {
			break
		}
		typ, n := binary.BigEndian.Uint16(b[o:]), int(binary.BigEndian.Uint16(b[o+8:]))
		o += 10
		if o+n > len(b) {
			break
		}
		off = o + n
		if !names[owner] {
			continue
		}
		switch {
		case typ == typeA && n == 4, typ == typeAAAA && n == 16:
			ip, _ := netip.AddrFromSlice(b[o : o+n])
			ips = append(ips, ip.Unmap())
		case typ == typeCNAME:
			if target, _, ok := readName(b, o, true); ok {
				names[target] = true
			}
		}
	}
	return ips, true
}

// readName reads a domain name at off and returns it in lower case with the
// offset that follows it. Compression pointers are followed only when allowed.
func readName(b []byte, off int, compressed bool) (string, int, bool) {
	var sb strings.Builder
	next, hops := -1, 0
	for off < len(b) {
		l := int(b[off])
		switch {
		case l == 0:
			if next < 0 {
				next = off + 1
			}
			return strings.ToLower(sb.String()), next, true
		case l&0xC0 == 0xC0:
			if !compressed || off+1 >= len(b) || hops == 8 {
				return "", 0, false
			}
			hops++
			if next < 0 {
				next = off + 2
			}
			off = int(binary.BigEndian.Uint16(b[off:]) & 0x3FFF)
		case l > maxLabel || off+1+l > len(b) || !validLabel(b[off+1:off+1+l]):
			return "", 0, false
		default:
			if sb.Len() > 0 {
				sb.WriteByte('.')
			}
			sb.Write(b[off+1 : off+1+l])
			if sb.Len() > maxName {
				return "", 0, false
			}
			off += 1 + l
		}
	}
	return "", 0, false
}

func validLabel(l []byte) bool {
	for _, c := range l {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// defaultResolvers returns the nameservers of /etc/resolv.conf on port 53.
func defaultResolvers() []netip.AddrPort {
	b, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	var out []netip.AddrPort
	for line := range strings.Lines(string(b)) {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		if a, err := netip.ParseAddr(f[1]); err == nil {
			out = append(out, netip.AddrPortFrom(a.WithZone("").Unmap(), dnsPort))
		}
	}
	return out
}
