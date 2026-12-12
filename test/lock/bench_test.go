package lock_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/scoutbin/pin/internal/event"
	"github.com/scoutbin/pin/internal/lock"
)

func BenchmarkSensitive(b *testing.B) {
	testcases := []struct {
		name  string
		entry lock.Entry
		want  bool
	}{
		{"workspace write", entry(event.Write, "./node_modules/left-pad/index.js"), false},
		{"sensitive read npmrc", entry(event.Read, "~/.npmrc"), true},
		{"sensitive read ssh key", entry(event.Read, "~/.ssh/id_ed25519"), true},
		{"start network tool", start("curl", ""), true},
	}
	for _, tc := range testcases {
		b.Run(tc.name, func(b *testing.B) {
			if lock.Sensitive(tc.entry) != tc.want {
				b.Fatalf("Sensitive = %v, want %v", !tc.want, tc.want)
			}
			for b.Loop() {
				lock.Sensitive(tc.entry)
			}
		})
	}
}

// syntheticLock returns lock text with n packages, each contributing file,
// start and network entries, plus an unattributed bucket.
func syntheticLock(n int) string {
	var sb strings.Builder
	sb.WriteString(hdr)
	sb.WriteString("! (unattributed) - read ~/.npmrc by node\n")
	sb.WriteString("(unattributed) - write ./dist/** by node\n")
	sb.WriteString("(unattributed) - write ./node_modules/** by node\n")
	for i := range n {
		fmt.Fprintf(&sb, "pkg%[1]d install write ./node_modules/pkg%[1]d/** by sh>node\n", i)
		fmt.Fprintf(&sb, "pkg%[1]d postinstall write ~/.cache/pkg%[1]d/** by sh>node\n", i)
		fmt.Fprintf(&sb, "pkg%[1]d postinstall move ./node_modules/pkg%[1]d/a.tmp ./node_modules/pkg%[1]d/a by sh>node\n", i)
		fmt.Fprintf(&sb, "pkg%[1]d postinstall delete ./node_modules/pkg%[1]d/*.tmp by node\n", i)
		fmt.Fprintf(&sb, "pkg%[1]d postinstall start ./node_modules/.bin/tool%[1]d:* by node\n", i)
		fmt.Fprintf(&sb, "pkg%[1]d postinstall connect host%[1]d.example.com:443 by node\n", i)
	}
	return sb.String()
}

func BenchmarkParse(b *testing.B) {
	testcases := []struct {
		name     string
		packages int
	}{
		{"500 packages", 500},
		{"1000 packages", 1000},
	}
	for _, tc := range testcases {
		text := syntheticLock(tc.packages)
		b.Run(tc.name, func(b *testing.B) {
			if _, err := lock.Parse(strings.NewReader(text)); err != nil {
				b.Fatal(err)
			}
			for b.Loop() {
				lock.Parse(strings.NewReader(text))
			}
		})
	}
}
