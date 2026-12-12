package lock

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

type atom struct {
	b    byte
	star bool
}

type segment struct {
	atoms []atom
	deep  bool
}

func (s segment) glob() bool {
	if s.deep {
		return true
	}
	for _, a := range s.atoms {
		if a.star {
			return true
		}
	}
	return false
}

// text renders the segment with globs as raw `*`.
func (s segment) text() string {
	if s.deep {
		return "**"
	}
	b := make([]byte, len(s.atoms))
	for i, a := range s.atoms {
		b[i] = a.b
		if a.star {
			b[i] = '*'
		}
	}
	return string(b)
}

func (s segment) literal() (string, bool) {
	if s.glob() {
		return "", false
	}
	return s.text(), true
}

// filePat is a rooted file pattern. The root is empty for a bare program name.
type filePat struct {
	root string
	segs []segment
}

type pattern interface {
	covers(pattern) bool
}

func parseAtoms(held string) ([]atom, error) {
	atoms := make([]atom, 0, len(held))
	for i := 0; i < len(held); i++ {
		switch c := held[i]; c {
		case '\\':
			i++
			if i == len(held) || (held[i] != '\\' && held[i] != '*') {
				return nil, errors.New("invalid escape in target")
			}
			atoms = append(atoms, atom{b: held[i]})
		case '*':
			atoms = append(atoms, atom{star: true})
		default:
			atoms = append(atoms, atom{b: c})
		}
	}
	return atoms, nil
}

func hasLiteralPrefix(atoms []atom, p string) bool {
	if len(atoms) < len(p) {
		return false
	}
	for i := 0; i < len(p); i++ {
		if atoms[i].star || atoms[i].b != p[i] {
			return false
		}
	}
	return true
}

func compileFile(held string) (*filePat, error) {
	atoms, err := parseAtoms(held)
	if err != nil {
		return nil, err
	}
	p := &filePat{}
	var rest []atom
	switch {
	case hasLiteralPrefix(atoms, "/"):
		p.root, rest = "/", atoms[1:]
	default:
		for _, r := range []string{"$TMP", "~", "."} {
			if !hasLiteralPrefix(atoms, r) {
				continue
			}
			p.root, rest = r, atoms[len(r):]
			if len(rest) > 0 {
				if rest[0].star || rest[0].b != '/' || len(rest) == 1 {
					return nil, errors.New("unrooted or malformed path")
				}
				rest = rest[1:]
			}
			break
		}
		if p.root == "" {
			return nil, errors.New("target is not rooted")
		}
	}
	if len(rest) == 0 {
		return p, nil
	}
	start := 0
	for i := 0; i <= len(rest); i++ {
		if i < len(rest) && (rest[i].star || rest[i].b != '/') {
			continue
		}
		s, err := newSegment(rest[start:i])
		if err != nil {
			return nil, err
		}
		p.segs = append(p.segs, s)
		start = i + 1
	}
	return p, nil
}

func newSegment(atoms []atom) (segment, error) {
	if len(atoms) == 0 {
		return segment{}, errors.New("empty path segment")
	}
	s := segment{atoms: atoms}
	if t := s.text(); t == "." || t == ".." {
		return segment{}, errors.New("non-canonical path segment")
	}
	for i := 1; i < len(atoms); i++ {
		if atoms[i].star && atoms[i-1].star {
			if len(atoms) != 2 {
				return segment{}, errors.New("** must be a whole segment")
			}
			return segment{deep: true}, nil
		}
	}
	return s, nil
}

func compileProgram(held string) (*filePat, error) {
	if held == "." || strings.HasPrefix(held, "./") {
		p, err := compileFile(held)
		if err == nil && len(p.segs) == 0 {
			return nil, errors.New("program target is the workspace")
		}
		return p, err
	}
	atoms, err := parseAtoms(held)
	if err != nil {
		return nil, err
	}
	for _, a := range atoms {
		if a.star || a.b == '/' {
			return nil, errors.New("unrooted glob or path in program")
		}
	}
	s, err := newSegment(atoms)
	if err != nil {
		return nil, err
	}
	return &filePat{segs: []segment{s}}, nil
}

// startPat is a start target: a program and the subcommand it was given. An
// empty sub matches a start without one and `*` matches any.
type startPat struct {
	prog *filePat
	sub  string
}

func (p startPat) covers(o pattern) bool {
	q, ok := o.(startPat)
	return ok && p.prog.covers(q.prog) && (p.sub == AnySubcommand || p.sub == q.sub)
}

func solve(n, m int, step func(i, j int, rec func(int, int) bool) bool) bool {
	memo := make([]int8, (n+1)*(m+1))
	var rec func(i, j int) bool
	rec = func(i, j int) bool {
		k := i*(m+1) + j
		if memo[k] != 0 {
			return memo[k] > 0
		}
		r := step(i, j, rec)
		memo[k] = -1
		if r {
			memo[k] = 1
		}
		return r
	}
	return rec(0, 0)
}

// atomsCover reports whether every string matched by q is matched by p. A star
// in q is opaque, so only a star in p can absorb it.
func atomsCover(p, q []atom) bool {
	return solve(len(p), len(q), func(i, j int, rec func(int, int) bool) bool {
		switch {
		case i == len(p):
			return j == len(q)
		case p[i].star:
			return rec(i+1, j) || (j < len(q) && rec(i, j+1))
		case j == len(q) || q[j].star:
			return false
		}
		return p[i].b == q[j].b && rec(i+1, j+1)
	})
}

func atomsIntersect(a, b []atom) bool {
	allStar := func(x []atom) bool {
		for _, t := range x {
			if !t.star {
				return false
			}
		}
		return true
	}
	return solve(len(a), len(b), func(i, j int, rec func(int, int) bool) bool {
		switch {
		case i == len(a):
			return allStar(b[j:])
		case j == len(b):
			return allStar(a[i:])
		case a[i].star || b[j].star:
			return rec(i+1, j) || rec(i, j+1)
		}
		return a[i].b == b[j].b && rec(i+1, j+1)
	})
}

func (p *filePat) covers(o pattern) bool {
	q, ok := o.(*filePat)
	if !ok || p.root != q.root {
		return false
	}
	return solve(len(p.segs), len(q.segs), func(i, j int, rec func(int, int) bool) bool {
		switch {
		case i == len(p.segs):
			return j == len(q.segs)
		case p.segs[i].deep:
			return rec(i+1, j) || (j < len(q.segs) && rec(i, j+1))
		case j == len(q.segs) || q.segs[j].deep:
			return false
		}
		return atomsCover(p.segs[i].atoms, q.segs[j].atoms) && rec(i+1, j+1)
	})
}

// literalMismatch reports whether the leading literal atoms of a and b differ,
// so no string can match both.
func literalMismatch(a, b []atom) bool {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i].star || b[i].star {
			return false
		}
		if a[i].b != b[i].b {
			return true
		}
	}
	return false
}

func (p *filePat) intersects(q *filePat) bool {
	if p.root != q.root {
		return false
	}
	if len(p.segs) > 0 && len(q.segs) > 0 && !p.segs[0].deep && !q.segs[0].deep &&
		literalMismatch(p.segs[0].atoms, q.segs[0].atoms) {
		return false
	}
	deepRest := func(s []segment) bool {
		for _, x := range s {
			if !x.deep {
				return false
			}
		}
		return true
	}
	return solve(len(p.segs), len(q.segs), func(i, j int, rec func(int, int) bool) bool {
		switch {
		case i == len(p.segs):
			return deepRest(q.segs[j:])
		case j == len(q.segs):
			return deepRest(p.segs[i:])
		case p.segs[i].deep || q.segs[j].deep:
			return rec(i+1, j) || rec(i, j+1)
		}
		return atomsIntersect(p.segs[i].atoms, q.segs[j].atoms) && rec(i+1, j+1)
	})
}

// literalPrefix is the number of leading segments without a glob.
func (p *filePat) literalPrefix() int {
	for i, s := range p.segs {
		if s.glob() {
			return i
		}
	}
	return len(p.segs)
}

func (p *filePat) globbed() bool { return p.literalPrefix() < len(p.segs) }

// Rooted joins a root and segments into a rooted path.
func Rooted(root string, segs []string) string {
	switch {
	case len(segs) == 0:
		return root
	case root == "/":
		return "/" + strings.Join(segs, "/")
	}
	return root + "/" + strings.Join(segs, "/")
}

// netPat is a network target: host (or `*`, `*.suffix`, an IP), port or `*`.
type netPat struct {
	host string
	ip   bool
	port string
	udp  bool
}

func (p netPat) wild() bool { return p.host == "*" || strings.HasPrefix(p.host, "*.") || p.port == "*" }

// ValidHostname reports whether h is a lowercase DNS name without a trailing
// dot and not shaped like an IP address.
func ValidHostname(h string) bool {
	if h == "" {
		return false
	}
	digits := true
	for label := range strings.SplitSeq(h, ".") {
		if label == "" {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case c >= '0' && c <= '9':
			case c >= 'a' && c <= 'z', c == '-', c == '_':
				digits = false
			default:
				return false
			}
		}
	}
	return !digits
}

func compileNet(t string) (netPat, error) {
	var p netPat
	if s, ok := strings.CutSuffix(t, "/udp"); ok {
		t, p.udp = s, true
	}
	var host, port string
	if strings.HasPrefix(t, "[") {
		i := strings.Index(t, "]:")
		if i < 0 {
			return p, errors.New("malformed IPv6 target")
		}
		a, err := netip.ParseAddr(t[1:i])
		if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" || a.String() != t[1:i] {
			return p, errors.New("non-canonical IPv6 address")
		}
		host, port, p.ip = t[1:i], t[i+2:], true
	} else {
		i := strings.LastIndexByte(t, ':')
		if i < 0 {
			return p, errors.New("target needs host:port")
		}
		host, port = t[:i], t[i+1:]
		switch {
		case host == "*":
		case strings.HasPrefix(host, "*."):
			if !ValidHostname(host[2:]) {
				return p, errors.New("invalid host glob")
			}
		case strings.Trim(host, "0123456789.") == "" && host != "":
			a, err := netip.ParseAddr(host)
			if err != nil || !a.Is4() || a.String() != host {
				return p, errors.New("non-canonical IPv4 address")
			}
			p.ip = true
		case !ValidHostname(host):
			return p, errors.New("invalid hostname")
		}
	}
	if port != "*" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != port {
			return p, errors.New("invalid port")
		}
	}
	p.host, p.port = host, port
	return p, nil
}

func (p netPat) covers(o pattern) bool {
	q, ok := o.(netPat)
	if !ok || p.udp != q.udp || (p.port != "*" && p.port != q.port) {
		return false
	}
	switch {
	case p.host == "*":
		return true
	case strings.HasPrefix(p.host, "*."):
		s := p.host[1:]
		switch {
		case q.ip || q.host == "*":
			return false
		case strings.HasPrefix(q.host, "*."):
			return q.host[1:] == s || strings.HasSuffix(q.host[1:], s)
		}
		return len(q.host) > len(s) && strings.HasSuffix(q.host, s)
	}
	return p.host == q.host && p.ip == q.ip
}
