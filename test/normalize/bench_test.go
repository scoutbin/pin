package normalize_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/scoutbin/pin/internal/event"
	"github.com/scoutbin/pin/internal/lock"
)

const benchPackages = 1000

func benchLock(b *testing.B) *lock.Lock {
	b.Helper()
	var sb strings.Builder
	sb.WriteString("pin-lock 2 observed=network,process,file\n")
	sb.WriteString("! (unattributed) - read ~/.npmrc by node\n(unattributed) - write ./dist/** by node\n")
	for i := range benchPackages {
		fmt.Fprintf(&sb, "pkg%[1]d install write ./node_modules/pkg%[1]d/** by node\n", i)
		fmt.Fprintf(&sb, "pkg%[1]d postinstall write ~/.cache/pkg%[1]d/** by sh>node\n", i)
		fmt.Fprintf(&sb, "pkg%[1]d postinstall delete ./node_modules/pkg%[1]d/*.tmp by node\n", i)
		fmt.Fprintf(&sb, "pkg%[1]d postinstall start ./node_modules/.bin/tool%[1]d:* by node\n", i)
		fmt.Fprintf(&sb, "pkg%[1]d postinstall connect host%[1]d.example.com:443 by node\n", i)
	}
	l, err := lock.Parse(strings.NewReader(sb.String()))
	if err != nil {
		b.Fatal(err)
	}
	return l
}

// BenchmarkJudge composes what the per-event judge does: literal and collapsed
// normalisation, then coverage of either against the lock.
func BenchmarkJudge(b *testing.B) {
	l := benchLock(b)
	last := benchPackages - 1
	pkg := fmt.Sprintf("pkg%d", last)
	pkgDir := fmt.Sprintf("%s/node_modules/%s", ws, pkg)
	testcases := []struct {
		name    string
		event   event.Event
		covered bool
	}{
		{"covered package write", attributed(file(event.Write, pkgDir+"/lib/index.js", nodeChain), pkg, "install", pkgDir), true},
		{"covered unattributed write", file(event.Write, ws+"/dist/app.js", nodeChain), true},
		{"uncovered package write", attributed(file(event.Write, pkgDir+"/lib/index.js", nodeChain), pkg, "postinstall", pkgDir), false},
		{"uncovered network connect", net("evil.example.org", "203.0.113.7", 443, "tcp"), false},
	}
	for _, tc := range testcases {
		judge := func() bool {
			literal, _ := ctx.Literal(tc.event)
			e, _ := ctx.Entry(tc.event)
			return l.Covers(literal) || l.Covers(e)
		}
		b.Run(tc.name, func(b *testing.B) {
			if judge() != tc.covered {
				b.Fatalf("covered = %v, want %v", !tc.covered, tc.covered)
			}
			for b.Loop() {
				judge()
			}
		})
	}
}
