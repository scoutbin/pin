package lock_test

import (
	"strings"
	"testing"

	"github.com/scoutbin/pin/internal/event"
	"github.com/scoutbin/pin/internal/lock"
)

const hdr = "pin-lock 2 observed=network,process,file\n"

func parse(t *testing.T, lines ...string) *lock.Lock {
	t.Helper()
	l, err := lock.Parse(strings.NewReader(hdr + strings.Join(lines, "\n") + "\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return l
}

func entry(a event.Action, target string, chain ...string) lock.Entry {
	if len(chain) == 0 {
		chain = []string{"node"}
	}
	return lock.Entry{Package: lock.Unattributed, Phase: lock.NoPhase, Action: a, Target: target, Chain: chain}
}

func start(program, subcommand string) lock.Entry {
	e := entry(event.Start, program)
	e.Subcommand = subcommand
	return e
}

func TestEncodingRoundTrip(t *testing.T) {
	testcases := []struct {
		name  string
		entry lock.Entry
		line  string
	}{
		{"space and separators in values", lock.Entry{Package: "a b", Phase: "x>y", Action: event.Write, Target: "./f", Chain: []string{"p#q", "r s"}},
			`a\x20b x\x3ey write ./f by p\x23q>r\x20s`},
		{"literal star in package", lock.Entry{Package: "a*b", Phase: "p", Action: event.Write, Target: "./f", Chain: []string{"n*"}},
			`a\x2ab p write ./f by n\x2a`},
		{"literal star and glob in target", lock.Entry{Package: "p", Phase: "q", Action: event.Write, Target: "./" + lock.EscapeLiteral("a*b") + "/*", Chain: []string{"node"}},
			`p q write ./a\x2ab/* by node`},
		{"literal backslash in target", lock.Entry{Package: "p", Phase: "q", Action: event.Write, Target: "./" + lock.EscapeLiteral(`a\b`), Chain: []string{"node"}},
			`p q write ./a\\b by node`},
		{"bidi and control", lock.Entry{Package: "p\u202eq", Phase: "t\tb", Action: event.Delete, Target: "./x\u202e\x01", Chain: []string{"n\u2066"}},
			`p\u202eq t\tb delete ./x\u202e\x01 by n\u2066`},
		{"invalid utf8", lock.Entry{Package: "p", Phase: "q", Action: event.Write, Target: "./a\xffb", Chain: []string{"n\xfe"}},
			`p q write ./a\xffb by n\xfe`},
		{"quote", lock.Entry{Package: `p"q`, Phase: "q", Action: event.Write, Target: "./f", Chain: []string{"node"}},
			`p\"q q write ./f by node`},
		{"move", lock.Entry{Package: "p", Phase: "q", Action: event.Move, Target: "./a b", Dest: "~/c", Chain: []string{"node"}},
			`p q move ./a\x20b ~/c by node`},
		{"start with subcommand", lock.Entry{Package: "p", Phase: "q", Action: event.Start, Target: "git", Subcommand: "cat-file", Chain: []string{"sh"}},
			`p q start git:cat-file by sh`},
		{"start with any subcommand", lock.Entry{Package: "p", Phase: "q", Action: event.Start, Target: "./bin/*", Subcommand: "*", Chain: []string{"sh"}},
			`p q start ./bin/*:* by sh`},
		{"colon in program with subcommand", lock.Entry{Package: "p", Phase: "q", Action: event.Start, Target: "a:b", Subcommand: "run", Chain: []string{"sh"}},
			`p q start a\x3ab:run by sh`},
		{"colon in program without subcommand", lock.Entry{Package: "p", Phase: "q", Action: event.Start, Target: "a:b", Chain: []string{"sh"}},
			`p q start a\x3ab by sh`},
		{"colon in a chain member is kept raw", lock.Entry{Package: "p", Phase: "q", Action: event.Start, Target: "git", Subcommand: "diff", Chain: []string{"a:b"}},
			`p q start git:diff by a:b`},
		{"comment", lock.Entry{Package: "p", Phase: "q", Action: event.Write, Target: "./f", Chain: []string{"node"}, Comment: "browser download # ok"},
			`p q write ./f by node # browser download # ok`},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			if got := lock.Line(tc.entry); got != tc.line {
				t.Fatalf("line = %q, want %q", got, tc.line)
			}
			l := lock.New([]event.Category{event.File})
			if !l.Add(tc.entry) {
				t.Fatal("entry not added")
			}
			out := l.Bytes()
			back, err := lock.Parse(strings.NewReader(string(out)))
			if err != nil {
				t.Fatalf("parse own output: %v", err)
			}
			if len(back.Entries) != 1 || back.Entries[0].Target != tc.entry.Target || back.Entries[0].Subcommand != tc.entry.Subcommand || back.Entries[0].Package != tc.entry.Package ||
				strings.Join(back.Entries[0].Chain, ">") != strings.Join(tc.entry.Chain, ">") || back.Entries[0].Phase != tc.entry.Phase {
				t.Fatalf("decoded %+v, want %+v", back.Entries, tc.entry)
			}
			if string(back.Bytes()) != string(out) {
				t.Fatalf("rewrite differs:\n%s\n%s", back.Bytes(), out)
			}
		})
	}
}

func TestParseRejects(t *testing.T) {
	long := "(unattributed) - write ./" + strings.Repeat("a", 64*1024) + " by node"
	testcases := []struct {
		name string
		in   string
		line int
		msg  string
	}{
		{"empty", "", 1, "missing header"},
		{"entry first", "(unattributed) - write ./a by node\n", 1, "upgrade pin"},
		{"unknown version", "pin-lock 3 observed=file\n", 1, "upgrade pin"},
		{"leading zero version", "pin-lock 01 observed=file\n", 1, "upgrade pin"},
		{"unknown category", "pin-lock 2 observed=file,disk\n", 1, "category"},
		{"duplicate category", "pin-lock 2 observed=file,file\n", 1, "category"},
		{"no observed", "pin-lock 1\n", 1, "header"},
		{"full-line comment", hdr + "# note\n", 2, "comment"},
		{"conflict marker", hdr + "(unattributed) - write ./a by node\n<<<<<<< HEAD\n", 3, "conflict"},
		{"conflict separator", hdr + "=======\n", 2, "conflict"},
		{"too few fields", hdr + "(unattributed) - write ./a\n", 2, "field count"},
		{"move with one target", hdr + "(unattributed) - move ./a by node\n", 2, "field count"},
		{"write with two targets", hdr + "(unattributed) - write ./a ./b by node\n", 2, "field count"},
		{"missing by", hdr + "(unattributed) - write ./a on node\n", 2, "by"},
		{"unknown action", hdr + "(unattributed) - chmod ./a by node\n", 2, "action"},
		{"double space", hdr + "(unattributed)  - write ./a by node\n", 2, "action"},
		{"non-canonical escape", hdr + `p q write ./\x61 by node` + "\n", 2, "non-canonical"},
		{"unicode escape of printable", hdr + `p q write ./\u00e9 by node` + "\n", 2, "non-canonical"},
		{"raw bidi", hdr + "p\u202eq - write ./a by node\n", 2, "non-canonical"},
		{"raw invalid utf8", hdr + "p - write ./a\xff by node\n", 2, "non-canonical"},
		{"raw control", hdr + "p - write ./a\x01 by node\n", 2, "non-canonical"},
		{"bad escape", hdr + `p - write ./a\q by node` + "\n", 2, "escape"},
		{"hex escaped phase dash", hdr + `p \x2d write ./a by node` + "\n", 2, "non-canonical"},
		{"glob in package", hdr + "a* - write ./a by node\n", 2, "glob"},
		{"glob in phase", hdr + "p * write ./a by node\n", 2, "glob"},
		{"glob in chain", hdr + "p - write ./a by sh>n*\n", 2, "glob"},
		{"empty subcommand", hdr + "p - start git: by node\n", 2, "subcommand"},
		{"uppercase subcommand", hdr + "p - start git:Diff by node\n", 2, "subcommand"},
		{"dotted subcommand", hdr + "p - start git:a.b by node\n", 2, "subcommand"},
		{"leading digit subcommand", hdr + "p - start git:1a by node\n", 2, "subcommand"},
		{"too long subcommand", hdr + "p - start git:a" + strings.Repeat("b", 32) + " by node\n", 2, "subcommand"},
		{"glob inside subcommand", hdr + "p - start git:d* by node\n", 2, "subcommand"},
		{"escaped subcommand", hdr + `p - start git:\x64iff by node` + "\n", 2, "subcommand"},
		{"raw colon in a v2 program", hdr + "p - start a:b:diff by node\n", 2, "subcommand"},
		{"empty chain member", hdr + "p - write ./a by sh>\n", 2, "empty"},
		{"bare double star", hdr + "p - write ** by node\n", 2, "rooted"},
		{"unrooted relative", hdr + "p - write src/a by node\n", 2, "rooted"},
		{"dot-prefixed name unrooted", hdr + "p - write .hidden by node\n", 2, "rooted"},
		{"unrooted star", hdr + "p - write *.js by node\n", 2, "rooted"},
		{"double star inside segment", hdr + "p - write ./a**b by node\n", 2, "whole segment"},
		{"triple star", hdr + "p - write ./*** by node\n", 2, "whole segment"},
		{"empty segment", hdr + "p - write ./a//b by node\n", 2, "empty"},
		{"trailing slash", hdr + "p - write ./a/ by node\n", 2, ""},
		{"dot segment", hdr + "p - write ./a/./b by node\n", 2, "segment"},
		{"dotdot segment", hdr + "p - write ./a/../b by node\n", 2, "segment"},
		{"tmp prefix lookalike", hdr + "p - write $TMPX/a by node\n", 2, ""},
		{"glob program basename", hdr + "p - start n* by node\n", 2, "program"},
		{"program path outside workspace", hdr + "p - start /usr/bin/sh by node\n", 2, "program"},
		{"uppercase host", hdr + "p - connect Example.com:443 by node\n", 2, "hostname"},
		{"trailing dot host", hdr + "p - connect example.com.:443 by node\n", 2, "hostname"},
		{"host glob mid label", hdr + "p - connect a*.example.com:443 by node\n", 2, "hostname"},
		{"host glob apex form", hdr + "p - connect *example.com:443 by node\n", 2, "hostname"},
		{"escaped star in host", hdr + `p - connect a\x2a.example.com:443 by node` + "\n", 2, "hostname"},
		{"no port", hdr + "p - connect example.com by node\n", 2, "host:port"},
		{"port zero", hdr + "p - connect example.com:0 by node\n", 2, "port"},
		{"port leading zero", hdr + "p - connect example.com:0443 by node\n", 2, "port"},
		{"port too large", hdr + "p - connect example.com:65536 by node\n", 2, "port"},
		{"tcp suffix", hdr + "p - connect example.com:443/tcp by node\n", 2, ""},
		{"ipv4 leading zero", hdr + "p - connect 010.0.0.1:80 by node\n", 2, "IPv4"},
		{"ipv4-mapped ipv6", hdr + "p - connect [::ffff:1.2.3.4]:443 by node\n", 2, "IPv6"},
		{"non-canonical ipv6", hdr + "p - connect [FD00:0::1]:443 by node\n", 2, "IPv6"},
		{"unbracketed ipv6", hdr + "p - connect fd00::1:443 by node\n", 2, "hostname"},
		{"sensitive without mark", hdr + "p - write ./a by node\n(unattributed) - read ~/.npmrc by node\n", 3, "lacks"},
		{"broad pattern without mark", hdr + "p - write ./** by node\n", 2, "lacks"},
		{"star port without mark", hdr + "p - connect example.com:* by node\n", 2, "lacks"},
		{"metadata without mark", hdr + "p - connect 169.254.169.254:80 by node\n", 2, "lacks"},
		{"curl without mark", hdr + "p install start curl by sh>node\n", 2, "lacks"},
		{"duplicate with different comment", hdr + "p - write ./a by node # one\np - write ./a by node # two\n", 3, "comment"},
		{"empty comment", hdr + "p - write ./a by node #\n", 2, "comment"},
		{"comment without space", hdr + "p - write ./a by node #x\n", 2, "comment"},
		{"hash inside token", hdr + "p - write ./a#b by node\n", 2, "comment"},
		{"unprintable comment", hdr + "p - write ./a by node # a\tb\n", 2, "comment"},
		{"bidi comment", hdr + "p - write ./a by node # a\u202eb\n", 2, "comment"},
		{"line too long", hdr + long + "\n", 2, "64 KiB"},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := lock.Parse(strings.NewReader(tc.in))
			if err == nil {
				t.Fatal("lock accepted")
			}
			want := "line " + string(rune('0'+tc.line)) + ":"
			if !strings.HasPrefix(err.Error(), want) {
				t.Fatalf("error %q lacks %q", err, want)
			}
			if !strings.Contains(err.Error(), tc.msg) {
				t.Fatalf("error %q lacks %q", err, tc.msg)
			}
		})
	}
}

func TestParseAccepts(t *testing.T) {
	testcases := []struct {
		name string
		in   string
		want string
	}{
		{"crlf blank lines and no final newline",
			"pin-lock 2 observed=file,network\r\n\r\np - write ./b by node\r\n\r\np - write ./a by node",
			"pin-lock 2 observed=network,file\np - write ./a by node\np - write ./b by node\n"},
		{"superfluous mark dropped",
			hdr + "! p - write ./dist/** by node\n",
			hdr + "p - write ./dist/** by node\n"},
		{"identical lines collapse and marks merge",
			hdr + "p - write ./a by node # c\n! p - write ./a by node # c\n",
			hdr + "p - write ./a by node # c\n"},
		{"sensitive marked kept",
			hdr + "! (unattributed) - read ~/.npmrc by node\n! p - write ./** by node\n! p - connect *:443 by node\n",
			hdr + "! (unattributed) - read ~/.npmrc by node\n! p - connect *:443 by node\n! p - write ./** by node\n"},
		{"v1 start is read as any subcommand",
			"pin-lock 1 observed=process\np - start git by node\n",
			"pin-lock 2 observed=process\np - start git:* by node\n"},
		{"v1 sensitive start and comment keep their meaning",
			"pin-lock 1 observed=process\n! p - start curl by sh>node # fetch\n",
			"pin-lock 2 observed=process\n! p - start curl:* by sh>node # fetch\n"},
		{"v1 program with a colon is escaped on rewrite",
			"pin-lock 1 observed=process\np - start a:b by node\n",
			"pin-lock 2 observed=process\np - start a\\x3ab:* by node\n"},
		{"v1 other actions are untouched",
			"pin-lock 1 observed=file\np - write ./a:b by node\n",
			"pin-lock 2 observed=file\np - write ./a:b by node\n"},
		{"tmp double star not marked",
			hdr + "p - write $TMP/** by node\n",
			hdr + "p - write $TMP/** by node\n"},
		{"glob segment edge forms",
			hdr + "p - write ./a/**/b/*.js by node\np - write / by node\np - write ~ by node\np - write $TMP by node\np - write . by node\n",
			hdr + "p - write $TMP by node\np - write . by node\np - write ./a/**/b/*.js by node\np - write / by node\np - write ~ by node\n"},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			l, err := lock.Parse(strings.NewReader(tc.in))
			if err != nil {
				t.Fatal(err)
			}
			if got := string(l.Bytes()); got != tc.want {
				t.Fatalf("got:\n%s\nwant:\n%s", got, tc.want)
			}
		})
	}
}

func TestSortOrderAndStableRewrite(t *testing.T) {
	unsorted := []string{
		"zed install write ./z/** by node",
		"esbuild postinstall start sh by node",
		"(unattributed) - write ./node_modules/** by node",
		"$odd - write ./x by node",
		"(unattributed) - delete ./dist/a by node",
		"(unattributed) - connect registry.npmjs.org:443 by node",
		"esbuild postinstall start ./node_modules/@esbuild/linux-x64/bin/esbuild by sh>node",
		"! (unattributed) - read ~/.npmrc by node",
		"puppeteer postinstall write ~/.cache/puppeteer/** by sh>node # browser download",
		"esbuild install connect a.example.com:443 by node",
		"(unattributed) - move ./a ./b by node",
		"(unattributed) - move ./a ./a2 by node",
		"(unattributed) - start sh by node",
		"(unattributed) - write ./node_modules/** by sh>node",
	}
	want := hdr + strings.Join([]string{
		"(unattributed) - connect registry.npmjs.org:443 by node",
		"(unattributed) - start sh by node",
		"! (unattributed) - read ~/.npmrc by node",
		"(unattributed) - write ./node_modules/** by node",
		"(unattributed) - write ./node_modules/** by sh>node",
		"(unattributed) - move ./a ./a2 by node",
		"(unattributed) - move ./a ./b by node",
		"(unattributed) - delete ./dist/a by node",
		"$odd - write ./x by node",
		"esbuild install connect a.example.com:443 by node",
		"esbuild postinstall start ./node_modules/@esbuild/linux-x64/bin/esbuild by sh>node",
		"esbuild postinstall start sh by node",
		"puppeteer postinstall write ~/.cache/puppeteer/** by sh>node # browser download",
		"zed install write ./z/** by node",
	}, "\n") + "\n"

	l := parse(t, unsorted...)
	if got := string(l.Bytes()); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	again, err := lock.Parse(strings.NewReader(want))
	if err != nil {
		t.Fatal(err)
	}
	if string(again.Bytes()) != want {
		t.Fatal("rewrite of canonical text differs")
	}
}

func TestCovers(t *testing.T) {
	l := parse(t,
		"(unattributed) - write ./dist/** by node",
		"(unattributed) - write ./src/a.js by node",
		"(unattributed) - write ./build/*/out.js by node",
		"(unattributed) - write $TMP/** by node",
		"(unattributed) - write ./pkg/**/gen/*.ts by node",
		"(unattributed) - write ./a/pre*fix by node",
		"(unattributed) - connect *.example.com:443 by node",
		"! (unattributed) - connect registry.npmjs.org:* by node",
		"(unattributed) - connect 10.0.0.1:80 by node",
		"(unattributed) - connect [fd00::1]:443 by node",
		"(unattributed) - connect dns.example.net:53/udp by node",
		"(unattributed) - start sh by node",
		"(unattributed) - start ./bin/* by node",
		"(unattributed) - start git:diff by node",
		"(unattributed) - start docker:* by node",
		"(unattributed) - start npm:run by sh>node",
		"p install write ./f by sh>node",
	)
	w, c, s := event.Write, event.Connect, event.Start
	testcases := []struct {
		name string
		e    lock.Entry
		want bool
	}{
		{"start exact subcommand", start("git", "diff"), true},
		{"start other subcommand", start("git", "status"), false},
		{"start without subcommand is not covered by an exact one", start("git", ""), false},
		{"start any subcommand is not covered by an exact one", start("git", "*"), false},
		{"any subcommand covers a subcommand", start("docker", "build"), true},
		{"any subcommand covers none", start("docker", ""), true},
		{"any subcommand covers itself", start("docker", "*"), true},
		{"plain program covers a start without subcommand", start("sh", ""), true},
		{"plain program does not cover a subcommand", start("sh", "diff"), false},
		{"plain program does not cover any", start("sh", "*"), false},
		{"double star zero segments", entry(w, "./dist"), true},
		{"double star deep", entry(w, "./dist/a/b/c"), true},
		{"prefix lookalike", entry(w, "./distro/x"), false},
		{"pattern within pattern", entry(w, "./dist/**"), true},
		{"glob within double star", entry(w, "./dist/*.js"), true},
		{"other dir", entry(w, "./other/**"), false},
		{"literal match", entry(w, "./src/a.js"), true},
		{"literal miss", entry(w, "./src/b.js"), false},
		{"star single segment", entry(w, "./build/x/out.js"), true},
		{"star does not cross segments", entry(w, "./build/x/y/out.js"), false},
		{"star needs a segment", entry(w, "./build/out.js"), false},
		{"equal star pattern", entry(w, "./build/*/out.js"), true},
		{"narrower star pattern", entry(w, "./build/a*/out.js"), true},
		{"wider star pattern", entry(w, "./*/out.js"), false},
		{"double star zero in middle", entry(w, "./pkg/gen/a.ts"), true},
		{"double star many in middle", entry(w, "./pkg/a/b/gen/z.ts"), true},
		{"middle mismatch", entry(w, "./pkg/a/gen/z.js"), false},
		{"star inside segment", entry(w, "./a/prefix"), true},
		{"star inside segment middle", entry(w, "./a/pre-and-fix"), true},
		{"star inside segment miss", entry(w, "./a/pre-and-fixx"), false},
		{"tmp", entry(w, "$TMP/x"), true},
		{"home is not tmp", entry(w, "~/x"), false},
		{"absolute is not workspace", entry(w, "/dist/x"), false},
		{"host wildcard subdomain", entry(c, "a.example.com:443"), true},
		{"host wildcard deep subdomain", entry(c, "a.b.example.com:443"), true},
		{"host wildcard excludes apex", entry(c, "example.com:443"), false},
		{"host wildcard needs label boundary", entry(c, "evilexample.com:443"), false},
		{"host wildcard other port", entry(c, "a.example.com:80"), false},
		{"host wildcard other proto", entry(c, "a.example.com:443/udp"), false},
		{"host wildcard pattern within", entry(c, "*.b.example.com:443"), true},
		{"host wildcard same pattern", entry(c, "*.example.com:443"), true},
		{"host wildcard wider pattern", entry(c, "*.com:443"), false},
		{"port wildcard", entry(c, "registry.npmjs.org:8080"), true},
		{"port wildcard other host", entry(c, "other.npmjs.org:8080"), false},
		{"port wildcard other proto", entry(c, "registry.npmjs.org:443/udp"), false},
		{"ipv4", entry(c, "10.0.0.1:80"), true},
		{"ipv4 other port", entry(c, "10.0.0.1:81"), false},
		{"ipv6", entry(c, "[fd00::1]:443"), true},
		{"udp", entry(c, "dns.example.net:53/udp"), true},
		{"udp as tcp", entry(c, "dns.example.net:53"), false},
		{"hostname entry never matches IP", entry(c, "10.9.9.9:53/udp"), false},
		{"ip entry never matches hostname", entry(c, "ten.example.net:80"), false},
		{"program basename", entry(s, "sh"), true},
		{"other program", entry(s, "bash"), false},
		{"program glob in workspace", entry(s, "./bin/tool"), true},
		{"program glob is one segment", entry(s, "./bin/a/b"), false},
		{"other chain", entry(w, "./dist/a", "sh", "node"), false},
		{"longer chain", entry(w, "./dist/a", "node", "x"), false},
		{"other action", entry(event.Delete, "./dist/a"), false},
		{"other package", lock.Entry{Package: "q", Phase: "install", Action: w, Target: "./f", Chain: []string{"sh", "node"}}, false},
		{"other phase", lock.Entry{Package: "p", Phase: "postinstall", Action: w, Target: "./f", Chain: []string{"sh", "node"}}, false},
		{"same package phase chain", lock.Entry{Package: "p", Phase: "install", Action: w, Target: "./f", Chain: []string{"sh", "node"}}, true},
		{"invalid entry", lock.Entry{Package: "p", Phase: "install", Action: w, Target: "./f"}, false},
		{"unrooted target", entry(w, "dist/a"), false},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			if got := l.Covers(tc.e); got != tc.want {
				t.Fatalf("Covers(%s) = %v, want %v", lock.Line(tc.e), got, tc.want)
			}
		})
	}
}

func TestMoveCoverNeedsBothTargets(t *testing.T) {
	l := parse(t, "(unattributed) - move ./a/** ./b/** by node")
	mv := func(src, dst string) lock.Entry {
		e := entry(event.Move, src)
		e.Dest = dst
		return e
	}
	testcases := []struct {
		src, dst string
		want     bool
	}{
		{"./a/x", "./b/y", true},
		{"./a/x", "./c/y", false},
		{"./c/x", "./b/y", false},
	}
	for _, tc := range testcases {
		if got := l.Covers(mv(tc.src, tc.dst)); got != tc.want {
			t.Errorf("move %s %s = %v, want %v", tc.src, tc.dst, got, tc.want)
		}
	}
}

func TestSensitive(t *testing.T) {
	w, r, c, s := event.Write, event.Read, event.Connect, event.Start
	testcases := []struct {
		name   string
		action event.Action
		target string
		dest   string
		want   bool
	}{
		{"npmrc read", r, "~/.npmrc", "", true},
		{"ssh file", w, "~/.ssh/id_ed25519", "", true},
		{"ssh dir pattern", w, "~/.ssh/**", "", true},
		{"aws", w, "~/.aws/credentials", "", true},
		{"docker config", w, "~/.docker/config.json", "", true},
		{"kube config", r, "~/.kube/config", "", true},
		{"gcloud dir", w, "~/.config/gcloud/x/y", "", true},
		{"zshrc", w, "~/.zshrc", "", true},
		{"env file", w, "./.env", "", true},
		{"env variant", w, "./.env.local", "", true},
		{"git hook", w, "./.git/hooks/pre-commit", "", true},
		{"git index", w, "./.git/index", "", false},
		{"workflow", w, "./.github/workflows/ci.yml", "", true},
		{"github dir pattern intersects workflows", w, "./.github/**", "", true},
		{"home config dir pattern intersects gcloud", w, "~/.config/**", "", true},
		{"npm cache pattern", w, "~/.npm/_cacache/**", "", false},
		{"puppeteer cache", w, "~/.cache/puppeteer/**", "", false},
		{"node_modules", w, "./node_modules/**", "", false},
		{"dist", w, "./dist/a.js", "", false},
		{"broad home", w, "~/**", "", true},
		{"broad workspace", w, "./**", "", true},
		{"broad root", w, "/**", "", true},
		{"broad star segment", w, "./*", "", true},
		{"broad star suffix", w, "./*.js", "", true},
		{"broad double star later", w, "./**/x", "", true},
		{"narrow star", w, "./src/*", "", false},
		{"tmp double star exempt", w, "$TMP/**", "", false},
		{"tmp single star", w, "$TMP/*", "", true},
		{"tmp file", w, "$TMP/.env", "", false},
		{"home dir without children", w, "~/.ssh", "", true},
		{"home sibling with shared prefix", w, "~/.sshx/key", "", false},
		{"home first segment mismatch", w, "~/.cache/x/**", "", false},
		{"workspace first segment mismatch", w, "./src/.env", "", false},
		{"workspace deep first segment later literal", w, "./.git/**", "", true},
		{"escaped star matches the env glob", w, `./.env\*`, "", true},
		{"escaped star mismatches literally", w, `./\*/x`, "", false},
		{"single segment prefix of sensitive dir", w, "/etc", "", false},
		{"single segment literal sensitive", w, "/etc/environment", "", true},
		{"root alone", w, "/", "", false},
		{"move into sensitive", event.Move, "./a", "~/.zshrc", true},
		{"move from sensitive", event.Move, "~/.npmrc", "./a", true},
		{"move harmless", event.Move, "./a", "./b", false},
		{"curl", s, "curl", "", true},
		{"wget in workspace", s, "./node_modules/.bin/wget", "", true},
		{"nc", s, "nc", "", true},
		{"node", s, "node", "", false},
		{"broad program pattern", s, "./**", "", true},
		{"metadata ipv4", c, "169.254.169.254:80", "", true},
		{"metadata ipv6", c, "[fd00:ec2::254]:443", "", true},
		{"metadata host", c, "metadata.google.internal:443", "", true},
		{"metadata via glob", c, "*.google.internal:443", "", true},
		{"metadata via short glob", c, "*.internal:443", "", true},
		{"registry", c, "registry.npmjs.org:443", "", false},
		{"unrelated glob", c, "*.npmjs.org:443", "", false},
		{"star host", c, "*:443", "", true},
		{"star port", c, "example.com:*", "", true},
		{"plain ip", c, "1.2.3.4:443", "", false},
		{"metadata udp", c, "169.254.169.254:53/udp", "", true},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			e := entry(tc.action, tc.target)
			e.Dest = tc.dest
			if got := lock.Sensitive(e); got != tc.want {
				t.Fatalf("Sensitive = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSensitiveStartFollowsTheProgram(t *testing.T) {
	testcases := []struct {
		program, subcommand string
		want                bool
	}{
		{"curl", "", true},
		{"curl", "get", true},
		{"curl", "*", true},
		{"nc", "*", true},
		{"git", "diff", false},
		{"git", "*", false},
		{"docker", "*", false},
	}
	for _, tc := range testcases {
		t.Run(tc.program+":"+tc.subcommand, func(t *testing.T) {
			if got := lock.Sensitive(start(tc.program, tc.subcommand)); got != tc.want {
				t.Fatalf("Sensitive = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestApprovableSubcommand(t *testing.T) {
	testcases := []struct {
		name, subcommand string
		want             bool
	}{
		{"none", "", true},
		{"word", "diff", true},
		{"hyphenated word", "cat-file", true},
		{"any", "*", false},
		{"uppercase", "Diff", false},
		{"dotted", "a.b", false},
		{"with a space", "a b", false},
		{"too long", "a" + strings.Repeat("b", 32), false},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			if got := lock.ApprovableTarget(start("git", tc.subcommand)); got != tc.want {
				t.Fatalf("ApprovableTarget = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestV1StartKeepsItsMeaning(t *testing.T) {
	l, err := lock.Parse(strings.NewReader("pin-lock 1 observed=process\n(unattributed) - start git by node\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"", "diff", "status"} {
		if !l.Covers(start("git", sub)) {
			t.Errorf("v1 start git does not cover subcommand %q", sub)
		}
	}
	if l.Covers(start("curl", "")) {
		t.Error("v1 start git covers curl")
	}
}

func TestSensitiveInvalidEntryFailsClosed(t *testing.T) {
	if !lock.Sensitive(entry(event.Write, "relative/path")) {
		t.Fatal("invalid entry reported as not sensitive")
	}
}

func TestAddMergesAndKeepsHandEdits(t *testing.T) {
	l := parse(t,
		"(unattributed) - write ./dist/** by node # build output",
		"! (unattributed) - write ./** by sh>node # hand approved",
		"p install connect *.example.com:443 by sh>node # cdn",
	)
	adds := []struct {
		name string
		e    lock.Entry
		want bool
	}{
		{"covered by hand pattern", entry(event.Write, "./dist/a.js"), false},
		{"covered by broad pattern", entry(event.Write, "./x/y", "sh", "node"), false},
		{"covered subdomain", lock.Entry{Package: "p", Phase: "install", Action: event.Connect, Target: "a.example.com:443", Chain: []string{"sh", "node"}}, false},
		{"new host", lock.Entry{Package: "p", Phase: "install", Action: event.Connect, Target: "example.com:443", Chain: []string{"sh", "node"}}, true},
		{"same again", lock.Entry{Package: "p", Phase: "install", Action: event.Connect, Target: "example.com:443", Chain: []string{"sh", "node"}}, false},
		{"new sensitive", lock.Entry{Package: "p", Phase: "install", Action: event.Start, Target: "curl", Chain: []string{"sh", "node"}}, true},
		{"new delete", entry(event.Delete, "./dist"), true},
		{"invalid entry", lock.Entry{Package: "p", Phase: "install", Action: event.Write, Target: "./f"}, false},
	}
	for _, tc := range adds {
		if got := l.Add(tc.e); got != tc.want {
			t.Errorf("%s: Add = %v, want %v", tc.name, got, tc.want)
		}
	}
	want := hdr + strings.Join([]string{
		"! (unattributed) - write ./** by sh>node # hand approved",
		"(unattributed) - write ./dist/** by node # build output",
		"(unattributed) - delete ./dist by node",
		"p install connect *.example.com:443 by sh>node # cdn",
		"p install connect example.com:443 by sh>node",
		"! p install start curl by sh>node",
	}, "\n") + "\n"
	if got := string(l.Bytes()); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	again, err := lock.Parse(strings.NewReader(want))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range adds {
		if again.Add(tc.e) {
			t.Errorf("%s: re-adding to the reparsed lock changed it", tc.name)
		}
	}
	if string(again.Bytes()) != want {
		t.Fatal("reparsed lock is not byte-identical")
	}
}

func TestID(t *testing.T) {
	base := entry(event.Write, "./a")
	withComment := base
	withComment.Comment = "why"
	sensitive := entry(event.Read, "~/.npmrc")
	sensitiveFlagged := sensitive
	sensitiveFlagged.Sensitive = true

	testcases := []struct {
		name string
		a, b lock.Entry
		same bool
	}{
		{"comment ignored", base, withComment, true},
		{"mark ignored", sensitive, sensitiveFlagged, true},
		{"target differs", base, entry(event.Write, "./b"), false},
		{"chain differs", base, entry(event.Write, "./a", "sh", "node"), false},
		{"action differs", base, entry(event.Delete, "./a"), false},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			if got := lock.ID(tc.a) == lock.ID(tc.b); got != tc.same {
				t.Fatalf("same = %v, want %v", got, tc.same)
			}
		})
	}
	if id := lock.ID(base); len(id) != 12 || id != lock.ID(base) {
		t.Fatalf("id %q is not a stable 12 character hash", id)
	}
}

func TestApprovableTarget(t *testing.T) {
	w, c, s := event.Write, event.Connect, event.Start
	testcases := []struct {
		name   string
		action event.Action
		target string
		dest   string
		want   bool
	}{
		{"literal file", w, "./out.log", "", true},
		{"literal home file", w, "~/.cache/x/y", "", true},
		{"first segment collapse", w, "./dist/**", "", true},
		{"workspace double star", w, "./**", "", false},
		{"home double star", w, "~/**", "", false},
		{"root double star", w, "/**", "", false},
		{"absolute dir collapse forged", w, "/etc/**", "", false},
		{"tmp collapse", w, "$TMP/**", "", true},
		{"tmp star", w, "$TMP/*", "", false},
		{"npm cache", w, "~/.npm/_cacache/**", "", true},
		{"npm logs", w, "~/.npm/_logs/**", "", true},
		{"pnpm store", w, "~/.local/share/pnpm/store/**", "", true},
		{"pnpm cache", w, "~/.cache/pnpm/**", "", true},
		{"pnpm legacy store", w, "~/.pnpm-store/**", "", true},
		{"home cache forged", w, "~/.cache/**", "", false},
		{"npm dir forged", w, "~/.npm/**", "", false},
		{"package dir", w, "./node_modules/esbuild/**", "", true},
		{"scoped package dir", w, "./node_modules/@esbuild/linux-x64/**", "", true},
		{"pnpm package dir", w, "./node_modules/.pnpm/*/node_modules/esbuild/**", "", true},
		{"pnpm literal with wildcard", w, "./node_modules/.pnpm/*/node_modules/esbuild/lib/x.js", "", true},
		{"wildcard elsewhere", w, "./node_modules/*/node_modules/esbuild/**", "", false},
		{"package subdir collapse forged", w, "./node_modules/esbuild/lib/**", "", false},
		{"scope dir is not a package", w, "./node_modules/@esbuild/**", "", false},
		{"suffix glob", w, "./src/*.js", "", false},
		{"inner double star", w, "./a/**/b", "", false},
		{"star segment", w, "./*/x", "", false},
		{"move forged destination", event.Move, "./a", "~/**", false},
		{"move literal", event.Move, "./a", "./b", true},
		{"move collapsed", event.Move, "./dist/**", "./b", true},
		{"literal host", c, "registry.npmjs.org:443", "", true},
		{"ip", c, "[fd00::1]:443", "", true},
		{"host glob", c, "*.example.com:443", "", false},
		{"star host", c, "*:443", "", false},
		{"star port", c, "example.com:*", "", false},
		{"program", s, "sh", "", true},
		{"program path", s, "./bin/tool", "", true},
		{"program path with pnpm wildcard", s, "./node_modules/.pnpm/*/node_modules/x/bin/x", "", true},
		{"program glob", s, "./bin/*", "", false},
		{"program broad", s, "./**", "", false},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			e := entry(tc.action, tc.target)
			e.Dest = tc.dest
			if got := lock.ApprovableTarget(e); got != tc.want {
				t.Fatalf("ApprovableTarget = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestStaleAndPrune(t *testing.T) {
	text := []string{
		"(unattributed) - write ./dist/** by node",
		"gone install write ./a by sh>node",
		"gone postinstall write ./b by sh>node",
		"kept install write ./a by sh>node",
	}
	installed := func(p string) bool { return p == "kept" }
	l := parse(t, text...)

	stale := l.Stale(installed)
	if len(stale) != 2 || stale[0].Package != "gone" || stale[1].Package != "gone" || len(l.Entries) != 4 {
		t.Fatalf("stale = %+v, entries %d", stale, len(l.Entries))
	}
	gone := l.Prune(installed)
	if len(gone) != 2 {
		t.Fatalf("pruned %d, want 2", len(gone))
	}
	want := hdr + "(unattributed) - write ./dist/** by node\nkept install write ./a by sh>node\n"
	if got := string(l.Bytes()); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	if l.Covers(gone[0]) {
		t.Fatal("pruned entry still covers")
	}
	if len(l.Stale(installed)) != 0 {
		t.Fatal("stale after prune")
	}
}

func TestWritePrefixes(t *testing.T) {
	l := parse(t,
		"(unattributed) - write ./dist/** by node",
		"p install write ./dist/** by sh>node",
		"(unattributed) - write ./a/b.txt by node",
		"(unattributed) - move ~/.cache/x/*/y $TMP/** by node",
		"(unattributed) - delete /var/lib/** by node",
		"(unattributed) - write ./build/*.js by node",
		"(unattributed) - connect example.com:443 by node",
		"(unattributed) - start sh by node",
		"! (unattributed) - read ~/.npmrc by node",
		"! (unattributed) - write ~/** by sh>node",
	)
	want := []string{"$TMP", "./a/b.txt", "./build", "./dist", "/var/lib", "~", "~/.cache/x"}
	got := lock.WritePrefixes(l)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestPorts(t *testing.T) {
	testcases := []struct {
		name  string
		lines []string
		ports []uint16
		any   bool
	}{
		{"tcp only, sorted and unique", []string{
			"(unattributed) - connect b.example.com:8080 by node",
			"(unattributed) - connect a.example.com:443 by node",
			"p install connect c.example.com:443 by node",
			"(unattributed) - connect 10.0.0.1:22 by node",
			"(unattributed) - connect dns.example.com:53/udp by node",
			"(unattributed) - write ./a by node",
		}, []uint16{22, 443, 8080}, false},
		{"any port", []string{
			"(unattributed) - connect a.example.com:443 by node",
			"! (unattributed) - connect a.example.com:* by node",
		}, []uint16{443}, true},
		{"udp star is not a tcp port", []string{
			"! (unattributed) - connect a.example.com:*/udp by node",
		}, nil, false},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			ports, anyPort := lock.Ports(parse(t, tc.lines...))
			if anyPort != tc.any || len(ports) != len(tc.ports) {
				t.Fatalf("got %v %v, want %v %v", ports, anyPort, tc.ports, tc.any)
			}
			for i := range ports {
				if ports[i] != tc.ports[i] {
					t.Fatalf("got %v, want %v", ports, tc.ports)
				}
			}
		})
	}
}

func TestCollapseHelpers(t *testing.T) {
	t.Run("cache collapse", func(t *testing.T) {
		testcases := []struct {
			in   string
			want string
			ok   bool
		}{
			{"$TMP/a/b", "$TMP/**", true},
			{"$TMP", "$TMP/**", true},
			{"~/.npm/_cacache/content-v2/x", "~/.npm/_cacache/**", true},
			{"~/.npm/_cacachex/x", "", false},
			{"~/.npm/other", "", false},
			{"~/.cache/pnpm/metadata/x", "~/.cache/pnpm/**", true},
			{"./.cache/pnpm/x", "", false},
		}
		for _, tc := range testcases {
			got, ok := lock.CacheCollapse(tc.in)
			if got != tc.want || ok != tc.ok {
				t.Errorf("CacheCollapse(%q) = %q, %v", tc.in, got, ok)
			}
		}
	})
	t.Run("package dir", func(t *testing.T) {
		testcases := []struct {
			in   string
			want bool
		}{
			{"./node_modules/esbuild", true},
			{"./node_modules/@esbuild/linux-x64", true},
			{"./node_modules/.pnpm/*/node_modules/esbuild", true},
			{"./node_modules/@esbuild", false},
			{"./node_modules/esbuild/lib", false},
			{"./node_modules", false},
			{".", false},
		}
		for _, tc := range testcases {
			if got := lock.PackageDir(tc.in); got != tc.want {
				t.Errorf("PackageDir(%q) = %v", tc.in, got)
			}
		}
	})
}
