package event

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// subcommandWord is the shape a subcommand must have. It keeps values, paths
// and secrets out of the lock.
var subcommandWord = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// ValidSubcommand reports whether s has the shape of a recorded subcommand.
func ValidSubcommand(s string) bool { return subcommandWord.MatchString(s) }

// valueOptions lists, per program basename, the global options that take
// their value as the next argument.
var valueOptions = map[string][]string{
	"git":    {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env"},
	"docker": {"-H", "--host", "-c", "--context", "--config", "-l", "--log-level"},
	"go":     {"-C"},
}

// Subcommand returns the subcommand of a program started with argv, or "".
// It walks argv after the program name, skips options and the values of the
// known value options, and takes the first other argument when it has the
// shape of a subcommand. It never looks further, so a script name or a
// value is not mistaken for one.
func Subcommand(program string, argv []string) string {
	if len(argv) < 2 {
		return ""
	}
	known := valueOptions[path.Base(program)]
	args := argv[1:]
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return ""
		case strings.HasPrefix(a, "-"):
			if slices.Contains(known, a) {
				i++
			}
		case ValidSubcommand(a):
			return a
		default:
			return ""
		}
	}
	return ""
}
