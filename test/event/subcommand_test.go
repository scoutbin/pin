package event_test

import (
	"strings"
	"testing"

	"github.com/scoutbin/pin/internal/event"
)

func TestSubcommand(t *testing.T) {
	testcases := []struct {
		name    string
		program string
		argv    []string
		want    string
	}{
		{"git skips flags and value options", "/usr/bin/git", []string{"git", "--no-pager", "-c", "core.quotePath=true", "diff"}, "diff"},
		{"git value option", "/usr/bin/git", []string{"git", "-C", "work", "diff"}, "diff"},
		{"value option with equals keeps the next token", "/usr/bin/git", []string{"git", "-C=x", "status"}, "status"},
		{"long value option with equals", "/usr/bin/git", []string{"git", "--git-dir=.git", "log"}, "log"},
		{"hyphenated subcommand", "/usr/bin/git", []string{"git", "cat-file", "--batch"}, "cat-file"},
		{"docker value options", "/usr/bin/docker", []string{"docker", "--context", "prod", "-H", "tcp://h", "build", "."}, "build"},
		{"go value option", "/usr/local/go/bin/go", []string{"go", "-C", "dir", "build"}, "build"},
		{"value option of another program is not skipped", "/usr/bin/go", []string{"go", "-c", "build"}, "build"},
		{"value option of an unknown program is not skipped", "/usr/bin/tool", []string{"tool", "-C", "work", "diff"}, "work"},
		{"script name is not a subcommand", "/usr/bin/node", []string{"node", "script.js", "arg"}, ""},
		{"shell command string", "/usr/bin/sh", []string{"sh", "-c", "echo x"}, ""},
		{"url", "/usr/bin/curl", []string{"curl", "https://x"}, ""},
		{"double dash stops", "/usr/bin/git", []string{"git", "--", "diff"}, ""},
		{"value option takes a double dash as its value", "/usr/bin/git", []string{"git", "-C", "--", "diff"}, "diff"},
		{"value option without a value", "/usr/bin/git", []string{"git", "-C"}, ""},
		{"no arguments", "/usr/bin/git", []string{"git"}, ""},
		{"no argv", "/usr/bin/git", nil, ""},
		{"only flags", "/usr/bin/git", []string{"git", "--version"}, ""},
		{"uppercase", "/usr/bin/git", []string{"git", "Diff"}, ""},
		{"path", "/usr/bin/git", []string{"git", "./diff"}, ""},
		{"dotted", "/usr/bin/git", []string{"git", "a.b"}, ""},
		{"leading digit", "/usr/bin/git", []string{"git", "1st"}, ""},
		{"empty argument", "/usr/bin/git", []string{"git", ""}, ""},
		{"longest accepted", "/usr/bin/git", []string{"git", "a" + strings.Repeat("b", 31)}, "a" + strings.Repeat("b", 31)},
		{"too long", "/usr/bin/git", []string{"git", "a" + strings.Repeat("b", 32)}, ""},
		{"never searches past the first argument", "/usr/bin/git", []string{"git", "a.b", "diff"}, ""},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			if got := event.Subcommand(tc.program, tc.argv); got != tc.want {
				t.Fatalf("Subcommand(%q, %q) = %q, want %q", tc.program, tc.argv, got, tc.want)
			}
		})
	}
}
