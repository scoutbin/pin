//go:build linux

package engine_test

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scoutbin/pin/internal/engine"
	"github.com/scoutbin/pin/internal/event"
)

type tcpListener struct {
	net.Listener
	port    int
	accepts atomic.Int32
}

func listenTCP(t *testing.T, addr string) *tcpListener {
	t.Helper()
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	tl := &tcpListener{Listener: l, port: l.Addr().(*net.TCPAddr).Port}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			tl.accepts.Add(1)
			c.Close()
		}
	}()
	return tl
}

func closedPort(t *testing.T) int {
	t.Helper()
	l := listenTCP(t, "127.0.0.1:0")
	l.Close()
	return l.port
}

type udpListener struct {
	net.PacketConn
	addr     netip.AddrPort
	received atomic.Int32
}

func listenUDP(t *testing.T) *udpListener {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	return &udpListener{PacketConn: pc, addr: pc.LocalAddr().(*net.UDPAddr).AddrPort()}
}

func (u *udpListener) count() {
	buf := make([]byte, 2048)
	for {
		if _, _, err := u.ReadFrom(buf); err != nil {
			return
		}
		u.received.Add(1)
	}
}

// startResolver answers A queries with 127.0.0.1, through a CNAME for names
// that start with "alias.", and AAAA queries with no records.
func startResolver(t *testing.T) netip.AddrPort {
	t.Helper()
	u := listenUDP(t)
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := u.ReadFrom(buf)
			if err != nil {
				return
			}
			q := buf[:n]
			var labels []string
			end := 12
			for end < n && q[end] != 0 {
				if end+1+int(q[end]) > n {
					end = n
					break
				}
				labels = append(labels, string(q[end+1:end+1+int(q[end])]))
				end += 1 + int(q[end])
			}
			if end+5 > n {
				continue
			}
			name := strings.Join(labels, ".")
			qtype := binary.BigEndian.Uint16(q[end+1:])
			var answers []byte
			count := 0
			rr := func(owner []byte, typ uint16, rdata []byte) {
				answers = append(answers, owner...)
				answers = binary.BigEndian.AppendUint16(answers, typ)
				answers = append(answers, 0, 1, 0, 0, 0, 60)
				answers = binary.BigEndian.AppendUint16(answers, uint16(len(rdata)))
				answers = append(answers, rdata...)
				count++
			}
			if qtype == 1 {
				owner := []byte{0xC0, 0x0C}
				if rest, ok := strings.CutPrefix(name, "alias."); ok {
					target := encodeName("real." + rest)
					rr(owner, 5, target)
					owner = target
				}
				rr(owner, 1, []byte{127, 0, 0, 1})
			}
			reply := append([]byte{}, q[:2]...)
			reply = append(reply, 0x81, 0x80, 0, 1, 0, byte(count), 0, 0, 0, 0)
			reply = append(reply, q[12:end+5]...)
			u.WriteTo(append(reply, answers...), from)
		}
	}()
	return u.addr
}

type netWant struct {
	IP      string
	Port    int
	Proto   string
	Host    string
	Blocked bool
}

func connects(events []event.Event) []netWant {
	var got []netWant
	for _, ev := range events {
		if ev.Action == event.Connect {
			got = append(got, netWant{ev.IP.String(), int(ev.Port), ev.Proto, ev.Host, ev.Blocked})
		}
	}
	return got
}

func assertConnects(t *testing.T, events []event.Event, want []netWant) {
	t.Helper()
	got := connects(events)
	cmp := func(a, b netWant) int {
		return strings.Compare(a.IP+strconv.Itoa(a.Port)+a.Proto, b.IP+strconv.Itoa(b.Port)+b.Proto)
	}
	slices.SortFunc(got, cmp)
	slices.SortFunc(want, cmp)
	if !slices.Equal(got, want) {
		t.Errorf("connect events = %+v, want %+v", got, want)
	}
}

func eventually(cond func() bool) bool {
	for range 40 {
		if cond() {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return cond()
}

func addr(port int) string { return "127.0.0.1:" + strconv.Itoa(port) }

func denyConnects(ev event.Event) bool { return ev.Action != event.Connect }

func TestTCPConnect(t *testing.T) {
	testcases := []struct {
		name     string
		listen   bool
		mode     string
		resolver bool
		errno    string
		soerror  string
		reported bool
	}{
		{name: "established", listen: true, mode: "block", errno: "ok", reported: true},
		{name: "refused", mode: "block", errno: "ECONNREFUSED", reported: true},
		{name: "nonblocking connects in the background", listen: true, mode: "nonblock", errno: "EINPROGRESS", soerror: "ok", reported: true},
		{name: "nonblocking refused in the background", mode: "nonblock", errno: "EINPROGRESS", soerror: "ECONNREFUSED", reported: true},
		{name: "tcp to a resolver is not an entry", listen: true, mode: "block", resolver: true, errno: "ok"},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			port := closedPort(t)
			var l *tcpListener
			if tc.listen {
				l = listenTCP(t, "127.0.0.1:0")
				port = l.port
			}
			cfg := engine.Config{}
			if tc.resolver {
				cfg.Resolvers = []netip.AddrPort{netip.MustParseAddrPort(addr(port))}
			} else {
				cfg.Resolvers = []netip.AddrPort{}
			}
			got, events, res := helperRunConfig(t, cfg, "tcp", addr(port), tc.mode)
			if got["errno"] != tc.errno || got["soerror"] != tc.soerror {
				t.Errorf("errno = %q, soerror = %q, want %q, %q", got["errno"], got["soerror"], tc.errno, tc.soerror)
			}
			var want []netWant
			if tc.reported {
				want = []netWant{{"127.0.0.1", port, "tcp", "", false}}
			}
			assertConnects(t, events, want)
			if !res.Coverage.Network {
				t.Error("network coverage is false")
			}
			if l != nil && !eventually(func() bool { return l.accepts.Load() == 1 }) {
				t.Errorf("accepts = %d, want 1", l.accepts.Load())
			}
		})
	}
}

func TestUnixSocketsAreNotNetworkEntries(t *testing.T) {
	path := workdir(t) + "/s"
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got, events, _ := helperRunConfig(t, engine.Config{Check: denyConnects}, "unix", path)
	if got["errno"] != "ok" {
		t.Errorf("errno = %q, want ok", got["errno"])
	}
	assertConnects(t, events, nil)
}

func TestEnforceNetwork(t *testing.T) {
	testcases := []struct {
		name    string
		check   func(event.Event) bool
		bound   func(port int) *engine.Bound
		errno   string
		accepts int32
		blocked bool
	}{
		{name: "check denies without sending a syn", check: denyConnects, errno: "EPERM", blocked: true},
		{
			name:  "landlock denies a port outside the bound although check allows",
			check: func(event.Event) bool { return true },
			bound: func(int) *engine.Bound { return &engine.Bound{TCPPorts: []uint16{1}} },
			errno: "EACCES",
		},
		{
			name:  "landlock allows a bound port",
			check: func(event.Event) bool { return true },
			bound: func(port int) *engine.Bound { return &engine.Bound{TCPPorts: []uint16{uint16(port)}} },
			errno: "ok", accepts: 1,
		},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			l := listenTCP(t, "127.0.0.1:0")
			cfg := engine.Config{Check: tc.check, Resolvers: []netip.AddrPort{}}
			if tc.bound != nil {
				cfg.Bound = tc.bound(l.port)
			}
			got, events, _ := helperRunConfig(t, cfg, "tcp", addr(l.port), "block")
			if got["errno"] != tc.errno {
				t.Errorf("errno = %q, want %q", got["errno"], tc.errno)
			}
			assertConnects(t, events, []netWant{{"127.0.0.1", l.port, "tcp", "", tc.blocked}})
			time.Sleep(300 * time.Millisecond)
			if !eventually(func() bool { return l.accepts.Load() == tc.accepts }) {
				t.Errorf("accepts = %d, want %d", l.accepts.Load(), tc.accepts)
			}
		})
	}
}

func TestHostnameLearning(t *testing.T) {
	testcases := []struct {
		name, query, mode, host string
		msglen                  string
	}{
		{name: "sendto", query: "pinned.example", mode: "sendto", host: "pinned.example"},
		{name: "connected send", query: "pinned.example", mode: "connected", host: "pinned.example"},
		{name: "sendmmsg of both families", query: "pinned.example", mode: "sendmmsg", host: "pinned.example", msglen: "32,32"},
		{name: "answer behind a CNAME", query: "alias.pinned.example", mode: "connected", host: "alias.pinned.example"},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			resolver := startResolver(t)
			l := listenTCP(t, "0.0.0.0:0")
			cfg := engine.Config{Resolvers: []netip.AddrPort{resolver}}
			got, events, res := helperRunConfig(t, cfg, "resolve", resolver.String(), tc.query, tc.mode, strconv.Itoa(l.port), "127.0.0.2")
			if got["ip"] != "127.0.0.1" || got["connect0"] != "ok" || got["connect1"] != "ok" {
				t.Fatalf("helper results = %v", got)
			}
			if tc.msglen != "" && (got["msglen"] != tc.msglen || got["sent"] != "2") {
				t.Errorf("sent = %q, msg_len = %q, want 2, %q", got["sent"], got["msglen"], tc.msglen)
			}
			assertConnects(t, events, []netWant{
				{"127.0.0.1", l.port, "tcp", tc.host, false},
				{"127.0.0.2", l.port, "tcp", "", false},
			})
			if !res.Coverage.Network {
				t.Error("network coverage is false")
			}
		})
	}
}

func TestUDPSends(t *testing.T) {
	testcases := []struct {
		name     string
		mode     string
		resolver bool
		port0    bool
		payload  string
		check    func(event.Event) bool
		connect  string // result of connect, when the mode connects
		errno    string
		events   int // udp events to the destination
		blocked  bool
		received int32
	}{
		{name: "probe without a send is not an entry", mode: "probe"},
		{name: "send is reported once per destination", mode: "send", payload: "ping", errno: "ok", events: 1, received: 2},
		{name: "sendto is reported", mode: "sendto", payload: "ping", errno: "ok", events: 1, received: 2},
		{name: "a TLS hello to the resolver is not DNS", mode: "send", resolver: true, payload: "\x16\x03\x01\x02\x01\x01\x01\x01\xfc\x03\x03abcdefgh", errno: "ok", events: 1},
		{name: "enforced connect is reported once", mode: "send", payload: "ping", check: func(event.Event) bool { return true }, connect: "ok", errno: "ok", events: 1, received: 2},
		{name: "denied connect never leaves", mode: "send", payload: "ping", check: denyConnects, connect: "EPERM", errno: "EDESTADDRREQ", events: 1, blocked: true},
		{name: "connect to port 0 is not checked", mode: "probe", port0: true, check: denyConnects, connect: "ok"},
		{name: "send to port 0 is still checked", mode: "send", port0: true, payload: "ping", check: denyConnects, connect: "ok", errno: "EPERM", events: 2, blocked: true},
		{name: "denied sendto never leaves", mode: "sendto", payload: "ping", check: denyConnects, errno: "EPERM", events: 2, blocked: true},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			u := listenUDP(t)
			go u.count()
			dest := u.addr
			cfg := engine.Config{Check: tc.check}
			if tc.port0 {
				dest = netip.AddrPortFrom(dest.Addr(), 0)
			}
			if tc.resolver {
				dest = startResolver(t)
				cfg.Resolvers = []netip.AddrPort{dest}
			} else {
				cfg.Resolvers = []netip.AddrPort{}
			}
			got, events, _ := helperRunConfig(t, cfg, "udp", dest.String(), tc.mode, tc.payload)
			if got["errno"] != tc.errno {
				t.Errorf("errno = %q, want %q", got["errno"], tc.errno)
			}
			if tc.mode != "sendto" && tc.connect != "" && got["connect"] != tc.connect {
				t.Errorf("connect = %q, want %q", got["connect"], tc.connect)
			}
			var want []netWant
			for range tc.events {
				want = append(want, netWant{"127.0.0.1", int(dest.Port()), "udp", "", tc.blocked})
			}
			assertConnects(t, events, want)
			if !tc.resolver && !eventually(func() bool { return u.received.Load() == tc.received }) {
				t.Errorf("received = %d, want %d", u.received.Load(), tc.received)
			}
		})
	}
}

func TestBindDropsTheSupervisorCopy(t *testing.T) {
	port := closedPort(t)
	got, _, _ := helperRunConfig(t, engine.Config{}, "rebind", addr(port))
	if got["first"] != "ok" || got["second"] != "ok" {
		t.Errorf("bind results = %v, want a closed listener's port to be free again", got)
	}
}

func TestSocketFlagsSurviveEmulation(t *testing.T) {
	testcases := []struct{ nonblock, cloexec string }{{"0", "0"}, {"1", "0"}, {"0", "1"}, {"1", "1"}}
	for _, tc := range testcases {
		t.Run("nonblock="+tc.nonblock+" cloexec="+tc.cloexec, func(t *testing.T) {
			got, _, _ := helperRunConfig(t, engine.Config{}, "sockflags", tc.nonblock, tc.cloexec)
			if got["nonblock"] != tc.nonblock || got["cloexec"] != tc.cloexec {
				t.Errorf("flags = %v", got)
			}
		})
	}
}

func fdCount() int {
	ents, _ := os.ReadDir("/proc/self/fd")
	return len(ents)
}

func TestHeldCopiesAreBounded(t *testing.T) {
	const sockets = 5000
	const limit = 4096
	l := listenTCP(t, "127.0.0.1:0")
	base := fdCount()
	peak := 0
	cfg := engine.Config{
		Resolvers: []netip.AddrPort{},
		OnEvent:   func(event.Event) { peak = max(peak, fdCount()) },
	}
	got, events, res := helperRunConfig(t, cfg, "many", addr(l.port), strconv.Itoa(sockets))
	if got["first"] != "ok" || got["last"] != "ok" {
		t.Errorf("connects = %v", got)
	}
	assertConnects(t, events, []netWant{{"127.0.0.1", l.port, "tcp", "", false}})
	if peak-base > limit+100 {
		t.Errorf("supervisor held %d descriptors, want at most %d", peak-base, limit)
	}
	if after := fdCount(); after > base+10 {
		t.Errorf("%d descriptors left after the run", after-base)
	}
	if res.Coverage.Network || !slices.ContainsFunc(res.Notes, func(n string) bool { return strings.Contains(n, "racy") }) {
		t.Errorf("coverage = %+v, notes = %v; an evicted socket must be reported", res.Coverage, res.Notes)
	}
}

// helperRunConfig runs a helper scenario with cfg and returns its results,
// events and the engine result.
func helperRunConfig(t *testing.T, cfg engine.Config, op string, args ...string) (map[string]string, []event.Event, engine.Result) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out := workdir(t) + "/out"
	args = slices.Clone(args)
	for i, a := range args {
		if a == "{out}" {
			args[i] = out
		}
	}
	cfg.Argv = append([]string{exe, helperMarker, op, out}, args...)
	res, events, err := run(t, cfg)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("helper %s: exit %d, err %v", op, res.ExitCode, err)
	}
	b, _ := os.ReadFile(out)
	got := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			got[k] = v
		}
	}
	return got, events, res
}

func TestPublicHostnames(t *testing.T) {
	if os.Getenv("PIN_TEST_NETWORK") != "1" {
		t.Skip("set PIN_TEST_NETWORK=1 to reach the internet")
	}
	testcases := []struct {
		name string
		argv []string
		host string
	}{
		{"curl", []string{"curl", "-s", "-o", "/dev/null", "--max-time", "30", "https://example.com"}, "example.com"},
		{"node", []string{"node", "-e", "require('https').get('https://registry.npmjs.org',r=>{r.resume();r.on('end',()=>process.exit(0))})"}, "registry.npmjs.org"},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := exec.LookPath(tc.argv[0]); err != nil {
				t.Skip(err)
			}
			res, events, err := run(t, engine.Config{Argv: tc.argv})
			if err != nil || res.ExitCode != 0 {
				t.Fatalf("exit %d, err %v", res.ExitCode, err)
			}
			seen := false
			for _, c := range connects(events) {
				if c.Port != 443 {
					continue
				}
				seen = true
				if c.Host != tc.host {
					t.Errorf("connect to %s:443 has host %q, want %q", c.IP, c.Host, tc.host)
				}
			}
			if !seen {
				t.Errorf("no connect to port 443 in %+v", events)
			}
		})
	}
}
