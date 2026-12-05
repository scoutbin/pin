package normalize_test

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/scoutbin/pin/internal/event"
	"github.com/scoutbin/pin/internal/lock"
	"github.com/scoutbin/pin/internal/normalize"
)

var ctx = normalize.Context{Workspace: "/home/runner/work/app", Home: "/home/runner", Tmp: "/tmp"}

const ws = "/home/runner/work/app"

var nodeChain = []string{"/usr/local/bin/node"}
var shNode = []string{"/usr/bin/sh", "/usr/local/bin/node"}

func file(a event.Action, path string, chain []string) event.Event {
	return event.Event{Action: a, Path: path, Chain: chain}
}

func attributed(ev event.Event, pkg, phase, pkgDir string) event.Event {
	ev.Package, ev.Phase, ev.PkgDir = pkg, phase, pkgDir
	return ev
}

func net(host, ip string, port uint16, proto string) event.Event {
	ev := event.Event{Action: event.Connect, Host: host, Port: port, Proto: proto, Chain: nodeChain}
	if ip != "" {
		ev.IP = netip.MustParseAddr(ip)
	}
	return ev
}

func move(src, dst string) event.Event {
	ev := file(event.Move, src, nodeChain)
	ev.Dest = dst
	return ev
}

func TestEntry(t *testing.T) {
	esbuildDir := ws + "/node_modules/esbuild"
	pnpmDir := ws + "/node_modules/.pnpm/esbuild@0.19.0/node_modules/esbuild"
	testcases := []struct {
		name string
		ev   event.Event
		want string
	}{
		{"top-level write collapses to first segment", file(event.Write, ws+"/dist/a/b.js", nodeChain), "(unattributed) - write ./dist/** by node"},
		{"top-level write in root stays literal", file(event.Write, ws+"/out.log", nodeChain), "(unattributed) - write ./out.log by node"},
		{"top-level write of workspace root", file(event.Write, ws, nodeChain), "(unattributed) - write . by node"},
		{"sensitive env file stays literal", file(event.Write, ws+"/.env.local", nodeChain), "! (unattributed) - write ./.env.local by node"},
		{"sensitive nested target stays literal", file(event.Write, ws+"/.github/workflows/ci.yml", nodeChain), "! (unattributed) - write ./.github/workflows/ci.yml by node"},
		{"git hook stays literal", file(event.Write, ws+"/.git/hooks/pre-commit", nodeChain), "! (unattributed) - write ./.git/hooks/pre-commit by node"},
		{"other git write collapses and is marked", file(event.Write, ws+"/.git/index", nodeChain), "! (unattributed) - write ./.git/** by node"},
		{"hostile file name", file(event.Write, ws+"/my file*", nodeChain), `(unattributed) - write ./my\x20file\x2a by node`},
		{"hostile nested file name collapses on literal segment", file(event.Write, ws+"/a*b/c", nodeChain), `(unattributed) - write ./a\x2ab/** by node`},
		{"package write in own dir collapses", attributed(file(event.Write, esbuildDir+"/bin/esbuild", shNode), "esbuild", "postinstall", esbuildDir), "esbuild postinstall write ./node_modules/esbuild/** by sh>node"},
		{"package dir itself collapses", attributed(file(event.Delete, esbuildDir, shNode), "esbuild", "postinstall", esbuildDir), "esbuild postinstall delete ./node_modules/esbuild/** by sh>node"},
		{"scoped package dir", attributed(file(event.Write, ws+"/node_modules/@esbuild/linux-x64/x", shNode), "@esbuild/linux-x64", "install", ws+"/node_modules/@esbuild/linux-x64"), "@esbuild/linux-x64 install write ./node_modules/@esbuild/linux-x64/** by sh>node"},
		{"write into another package stays literal", attributed(file(event.Write, ws+"/node_modules/other/index.js", shNode), "evil", "postinstall", ws+"/node_modules/evil"), "evil postinstall write ./node_modules/other/index.js by sh>node"},
		{"write into sibling with shared prefix stays literal", attributed(file(event.Write, ws+"/node_modules/esbuild-x/i.js", shNode), "esbuild", "postinstall", esbuildDir), "esbuild postinstall write ./node_modules/esbuild-x/i.js by sh>node"},
		{"package write outside its dir stays literal", attributed(file(event.Write, ws+"/dist/a.js", shNode), "esbuild", "postinstall", esbuildDir), "esbuild postinstall write ./dist/a.js by sh>node"},
		{"root project write is not collapsed", attributed(file(event.Write, ws+"/dist/a.js", shNode), "app", "build", ws), "app build write ./dist/a.js by sh>node"},
		{"pnpm package dir uses wildcard", attributed(file(event.Write, pnpmDir+"/bin/x", shNode), "esbuild", "postinstall", pnpmDir), "esbuild postinstall write ./node_modules/.pnpm/*/node_modules/esbuild/** by sh>node"},
		{"pnpm other package literal uses wildcard", attributed(file(event.Write, ws+"/node_modules/.pnpm/other@1.0.0_peer@2.0.0/node_modules/other/x", shNode), "esbuild", "postinstall", pnpmDir), "esbuild postinstall write ./node_modules/.pnpm/*/node_modules/other/x by sh>node"},
		{"pnpm scoped virtual dir", attributed(file(event.Write, ws+"/node_modules/.pnpm/@scope+name@1.0.0/node_modules/@scope/name/x", shNode), "a", "install", ws+"/node_modules/a"), "a install write ./node_modules/.pnpm/*/node_modules/@scope/name/x by sh>node"},
		{"pnpm non-version dir kept", file(event.Write, ws+"/node_modules/.pnpm/lock.yaml", nodeChain), "(unattributed) - write ./node_modules/** by node"},
		{"tmp", file(event.Write, "/tmp/x/y", nodeChain), "(unattributed) - write $TMP/** by node"},
		{"tmp attributed", attributed(file(event.Delete, "/tmp/build-1", shNode), "p", "install", ws+"/node_modules/p"), "p install delete $TMP/** by sh>node"},
		{"npm cache", file(event.Write, "/home/runner/.npm/_cacache/content-v2/sha512/ab", nodeChain), "(unattributed) - write ~/.npm/_cacache/** by node"},
		{"npm logs", file(event.Write, "/home/runner/.npm/_logs/1.log", nodeChain), "(unattributed) - write ~/.npm/_logs/** by node"},
		{"pnpm store", file(event.Write, "/home/runner/.local/share/pnpm/store/v3/x", nodeChain), "(unattributed) - write ~/.local/share/pnpm/store/** by node"},
		{"pnpm cache", file(event.Write, "/home/runner/.cache/pnpm/metadata/x", nodeChain), "(unattributed) - write ~/.cache/pnpm/** by node"},
		{"pnpm legacy store", file(event.Write, "/home/runner/.pnpm-store/v3/x", nodeChain), "(unattributed) - write ~/.pnpm-store/** by node"},
		{"other npm dir stays literal", file(event.Write, "/home/runner/.npm/_update-notifier-last-checked", nodeChain), "(unattributed) - write ~/.npm/_update-notifier-last-checked by node"},
		{"home cache of a package stays literal", attributed(file(event.Write, "/home/runner/.cache/puppeteer/chrome/x", shNode), "puppeteer", "postinstall", ws+"/node_modules/puppeteer"), "puppeteer postinstall write ~/.cache/puppeteer/chrome/x by sh>node"},
		{"sensitive read", file(event.Read, "/home/runner/.npmrc", nodeChain), "! (unattributed) - read ~/.npmrc by node"},
		{"absolute path", file(event.Write, "/etc/hosts", nodeChain), "(unattributed) - write /etc/hosts by node"},
		{"home prefix lookalike", file(event.Write, "/home/runnerx/a", nodeChain), "(unattributed) - write /home/runnerx/a by node"},
		{"delete literal", file(event.Delete, ws+"/a", nodeChain), "(unattributed) - delete ./a by node"},
		{"move collapses each side", move(ws+"/dist/a", ws+"/b"), "(unattributed) - move ./dist/** ./b by node"},
		{"move into sensitive", move(ws+"/a", "/home/runner/.zshrc"), "! (unattributed) - move ./a ~/.zshrc by node"},
		{"start program in workspace", attributed(event.Event{Action: event.Start, Path: ws + "/node_modules/@esbuild/linux-x64/bin/esbuild", Chain: shNode}, "esbuild", "postinstall", ""), "esbuild postinstall start ./node_modules/@esbuild/linux-x64/bin/esbuild by sh>node"},
		{"start program outside workspace uses basename", attributed(event.Event{Action: event.Start, Path: "/usr/bin/sh", Chain: []string{"/usr/local/bin/node"}}, "esbuild", "postinstall", ""), "esbuild postinstall start sh by node"},
		{"start with subcommand", event.Event{Action: event.Start, Path: "/usr/bin/git", Subcommand: "diff", Chain: shNode}, "(unattributed) - start git:diff by sh>node"},
		{"start with subcommand in workspace", event.Event{Action: event.Start, Path: ws + "/bin/review", Subcommand: "scan", Chain: nodeChain}, "(unattributed) - start ./bin/review:scan by node"},
		{"colon in program is escaped", event.Event{Action: event.Start, Path: "/usr/bin/a:b", Subcommand: "run", Chain: nodeChain}, `(unattributed) - start a\x3ab:run by node`},
		{"colon in program without subcommand", event.Event{Action: event.Start, Path: "/usr/bin/a:b", Chain: nodeChain}, `(unattributed) - start a\x3ab by node`},
		{"curl with subcommand is marked", event.Event{Action: event.Start, Path: "/usr/bin/curl", Subcommand: "get", Chain: nodeChain}, "! (unattributed) - start curl:get by node"},
		{"chain members stay plain programs", event.Event{Action: event.Start, Path: "/usr/bin/git", Subcommand: "diff", Chain: []string{"/usr/bin/git", "/usr/bin/sh"}}, "(unattributed) - start git:diff by git>sh"},
		{"start curl is marked", attributed(event.Event{Action: event.Start, Path: "/usr/bin/curl", Chain: shNode}, "p", "install", ""), "! p install start curl by sh>node"},
		{"start unattributed curl is marked", event.Event{Action: event.Start, Path: "/usr/bin/curl", Chain: nodeChain}, "! (unattributed) - start curl by node"},
		{"start pnpm program uses wildcard", event.Event{Action: event.Start, Path: ws + "/node_modules/.pnpm/esbuild@0.19.0/node_modules/esbuild/bin/esbuild", Chain: nodeChain}, "(unattributed) - start ./node_modules/.pnpm/*/node_modules/esbuild/bin/esbuild by node"},
		{"chain member in workspace is relative", file(event.Write, ws+"/a", []string{ws + "/node_modules/.bin/tool", "/usr/bin/node"}), "(unattributed) - write ./a by ./node_modules/.bin/tool>node"},
		{"attributed without phase", attributed(file(event.Write, ws+"/a", shNode), "app", "", ws), "app - write ./a by sh>node"},
		{"hostname lowercased and dot trimmed", net("Registry.NPMjs.org.", "104.16.0.1", 443, "tcp"), "(unattributed) - connect registry.npmjs.org:443 by node"},
		{"hostname wins over ip", net("example.com", "10.0.0.1", 8080, "tcp"), "(unattributed) - connect example.com:8080 by node"},
		{"ipv4 without hostname", net("", "10.0.0.1", 80, "tcp"), "(unattributed) - connect 10.0.0.1:80 by node"},
		{"ipv4-mapped ipv6 unmapped", net("", "::ffff:10.0.0.1", 80, "tcp"), "(unattributed) - connect 10.0.0.1:80 by node"},
		{"ipv6 bracketed", net("", "2606:4700::6810:84e5", 443, "tcp"), "(unattributed) - connect [2606:4700::6810:84e5]:443 by node"},
		{"ipv6 zone dropped", net("", "fe80::1%eth0", 443, "tcp"), "(unattributed) - connect [fe80::1]:443 by node"},
		{"udp suffix", net("dns.example.net", "", 53, "udp"), "(unattributed) - connect dns.example.net:53/udp by node"},
		{"invalid hostname falls back to ip", net("a b.example.com", "10.0.0.1", 443, "tcp"), "(unattributed) - connect 10.0.0.1:443 by node"},
		{"hostname with glob falls back to ip", net("*.example.com", "10.0.0.1", 443, "tcp"), "(unattributed) - connect 10.0.0.1:443 by node"},
		{"ip-like hostname falls back to ip", net("1.2.3.4", "10.0.0.1", 443, "tcp"), "(unattributed) - connect 10.0.0.1:443 by node"},
		{"metadata ip is marked", net("", "169.254.169.254", 80, "tcp"), "! (unattributed) - connect 169.254.169.254:80 by node"},
		{"metadata host is marked", net("metadata.google.internal", "", 80, "tcp"), "! (unattributed) - connect metadata.google.internal:80 by node"},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			e, ok := ctx.Entry(tc.ev)
			if !ok {
				t.Fatal("event omitted")
			}
			if got := lock.Line(e); got != tc.want {
				t.Fatalf("got  %s\nwant %s", got, tc.want)
			}
			if e.Sensitive != strings.HasPrefix(tc.want, "! ") {
				t.Fatalf("Sensitive = %v", e.Sensitive)
			}
		})
	}
}

func TestEntryOmitsAndDropsUnusable(t *testing.T) {
	testcases := []struct {
		name string
		ev   event.Event
	}{
		{"dev null", file(event.Write, "/dev/null", nodeChain)},
		{"dev tty", file(event.Write, "/dev/tty", nodeChain)},
		{"dev random", file(event.Delete, "/dev/random", nodeChain)},
		{"dev urandom", file(event.Write, "/dev/urandom", nodeChain)},
		{"no host and no ip", net("", "", 80, "tcp")},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			if e, ok := ctx.Entry(tc.ev); ok {
				t.Fatalf("not omitted: %s", lock.Line(e))
			}
		})
	}
	if _, ok := ctx.Entry(file(event.Write, "/dev/shm/x", nodeChain)); !ok {
		t.Fatal("/dev/shm/x omitted")
	}
}

func TestRootsNest(t *testing.T) {
	nested := normalize.Context{Workspace: "/home/u/proj", Home: "/home/u", Tmp: "/home/u/tmp"}
	testcases := []struct {
		name string
		ctx  normalize.Context
		path string
		want string
	}{
		{"workspace under home", nested, "/home/u/proj/dist/a", "(unattributed) - write ./dist/** by node"},
		{"tmp under home", nested, "/home/u/tmp/x", "(unattributed) - write $TMP/** by node"},
		{"home", nested, "/home/u/.cache/x", "(unattributed) - write ~/.cache/x by node"},
		{"workspace prefix lookalike", nested, "/home/u/projx/a", "(unattributed) - write ~/projx/a by node"},
		{"home under tmp", normalize.Context{Workspace: "/tmp/w", Home: "/tmp/h", Tmp: "/tmp"}, "/tmp/h/.cache/x", "(unattributed) - write ~/.cache/x by node"},
		{"workspace under tmp", normalize.Context{Workspace: "/tmp/w", Home: "/root", Tmp: "/tmp"}, "/tmp/w/out.txt", "(unattributed) - write ./out.txt by node"},
		{"different checkouts give the same lock", normalize.Context{Workspace: "/builds/x/y", Home: "/root", Tmp: "/tmp"}, "/builds/x/y/dist/a", "(unattributed) - write ./dist/** by node"},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			e, ok := tc.ctx.Entry(file(event.Write, tc.path, nodeChain))
			if !ok || lock.Line(e) != tc.want {
				t.Fatalf("got %q, want %q", lock.Line(e), tc.want)
			}
		})
	}
}

func TestLiteralSkipsCollapse(t *testing.T) {
	testcases := []struct {
		name string
		ev   event.Event
		want string
	}{
		{"top-level write", file(event.Write, ws+"/dist/a.js", nodeChain), "(unattributed) - write ./dist/a.js by node"},
		{"tmp", file(event.Write, "/tmp/x", nodeChain), "(unattributed) - write $TMP/x by node"},
		{"pnpm path keeps version", file(event.Write, ws+"/node_modules/.pnpm/a@1.0.0/node_modules/a/x", nodeChain), "(unattributed) - write ./node_modules/.pnpm/a@1.0.0/node_modules/a/x by node"},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			e, ok := ctx.Literal(tc.ev)
			if !ok || lock.Line(e) != tc.want {
				t.Fatalf("got %q, want %q", lock.Line(e), tc.want)
			}
		})
	}
}

func TestCollapsedAndLiteralMeetHandWrittenEntries(t *testing.T) {
	l, err := lock.Parse(strings.NewReader("pin-lock 2 observed=file\n(unattributed) - write ./dist/a.js by node\n(unattributed) - write ./gen/** by node\n"))
	if err != nil {
		t.Fatal(err)
	}
	testcases := []struct {
		name string
		path string
		want bool
	}{
		{"hand-written literal covers the literal event", ws + "/dist/a.js", true},
		{"hand-written pattern covers the collapsed event", ws + "/gen/x/y", true},
		{"uncovered", ws + "/dist/b.js", false},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			ev := file(event.Write, tc.path, nodeChain)
			collapsed, _ := ctx.Entry(ev)
			literal, _ := ctx.Literal(ev)
			if got := l.Covers(literal) || l.Covers(collapsed); got != tc.want {
				t.Fatalf("covered = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestEntriesFormAValidApprovableLock(t *testing.T) {
	events := []event.Event{
		file(event.Write, ws+"/dist/a/b.js", nodeChain),
		file(event.Write, ws+"/my file*", nodeChain),
		file(event.Write, ws+"/.git/index", nodeChain),
		file(event.Write, "/tmp/x", nodeChain),
		file(event.Write, "/home/runner/.npm/_cacache/x", nodeChain),
		attributed(file(event.Write, ws+"/node_modules/.pnpm/esbuild@0.19.0/node_modules/esbuild/bin/x", shNode), "esbuild", "postinstall", ws+"/node_modules/.pnpm/esbuild@0.19.0/node_modules/esbuild"),
		attributed(file(event.Write, ws+"/node_modules/other/x", shNode), "evil", "postinstall", ws+"/node_modules/evil"),
		move(ws+"/dist/a", ws+"/b"),
		net("Example.com.", "10.0.0.1", 443, "tcp"),
		net("", "::ffff:10.0.0.1", 53, "udp"),
		file(event.Read, "/home/runner/.npmrc", nodeChain),
		{Action: event.Start, Path: "/usr/bin/curl", Chain: shNode, Package: "p", Phase: "install"},
		{Action: event.Start, Path: ws + "/node_modules/.pnpm/a@1.0.0/node_modules/a/bin/a", Chain: nodeChain},
	}
	l := lock.New([]event.Category{event.Network, event.Process, event.File})
	for _, ev := range events {
		e, ok := ctx.Entry(ev)
		if !ok {
			t.Fatalf("omitted %+v", ev)
		}
		if !lock.ApprovableTarget(e) {
			t.Errorf("collapse output not approvable: %s", lock.Line(e))
		}
		if !l.Add(e) {
			t.Errorf("not added: %s", lock.Line(e))
		}
	}
	out := l.Bytes()
	back, err := lock.Parse(strings.NewReader(string(out)))
	if err != nil {
		t.Fatalf("own output rejected: %v\n%s", err, out)
	}
	if string(back.Bytes()) != string(out) {
		t.Fatal("rewrite differs")
	}
}

func TestResolve(t *testing.T) {
	testcases := []struct {
		in   string
		want string
	}{
		{".", ws},
		{"./dist", ws + "/dist"},
		{"./a/b", ws + "/a/b"},
		{"~", "/home/runner"},
		{"~/.cache/x", "/home/runner/.cache/x"},
		{"$TMP", "/tmp"},
		{"$TMP/x", "/tmp/x"},
		{"/var/lib", "/var/lib"},
		{"/", "/"},
		{"dist/a", ""},
	}
	for _, tc := range testcases {
		if got := ctx.Resolve(tc.in); got != tc.want {
			t.Errorf("Resolve(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
