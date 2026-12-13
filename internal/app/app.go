// Package app holds pin's four commands: record, audit and enforce wrap a
// command, approve adds reported findings to the lock.
package app

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/scoutbin/pin/internal/engine"
	"github.com/scoutbin/spine"
	"github.com/scoutbin/spine/cli"
)

const defaultLock = "pin.lock"

// Deps are the seams the commands run against: the engine, and the input
// approve prompts on.
type Deps struct {
	Run         func(context.Context, engine.Config) (engine.Result, error)
	Stdin       io.Reader
	Interactive bool
}

type app struct {
	env  spine.Env
	deps Deps
}

// Commands returns record, audit, enforce and approve. env supplies the
// streams, the environment and the terminal detection.
func Commands(env spine.Env, deps Deps) []*cli.Command {
	a := &app{env: env, deps: deps}
	lock := cli.Flag{Name: "lock", Kind: cli.KindString, Default: defaultLock, Help: "Lock file; its directory is the workspace"}
	rep := cli.Flag{Name: "report", Kind: cli.KindString, Help: "Write the JSON report to this file"}
	command := cli.Arg{Name: "command", Variadic: true, Passthrough: true, Help: "Command to run, after pin's flags; everything after its first word is passed to it"}
	wrap := func(mode, summary string, extra ...cli.Flag) *cli.Command {
		return &cli.Command{
			Name:    mode,
			Summary: summary,
			Flags:   append([]cli.Flag{lock, rep}, extra...),
			Args:    []cli.Arg{command},
			Run:     func(c *cli.Context) error { return a.wrap(mode, c) },
		}
	}
	return []*cli.Command{
		wrap(modeRecord, "Run a command and merge its behaviour into the lock",
			cli.Flag{Name: "prune", Kind: cli.KindBool, Help: "Remove entries of packages that are no longer installed"}),
		wrap(modeAudit, "Run a command and report behaviour outside the lock",
			cli.Flag{Name: "fail-on-findings", Kind: cli.KindBool, Help: "Exit 78 on findings and 79 on an incomplete run"},
			cli.Flag{Name: "comment", Kind: cli.KindString, Help: "Write the behaviour changes as a pull request comment body to this file"}),
		wrap(modeEnforce, "Run a command and block behaviour outside the lock"),
		{
			Name:    "approve",
			Summary: "Add findings from a report to the lock",
			Flags: []cli.Flag{
				lock,
				{Name: "all", Kind: cli.KindBool, Help: "Select every finding"},
				{Name: "package", Kind: cli.KindString, Help: "Select the findings of these packages (comma-separated)"},
				{Name: "finding", Kind: cli.KindString, Help: "Select these finding ids (comma-separated)"},
				{Name: "include-sensitive", Kind: cli.KindBool, Help: "Allow sensitive findings to be added"},
			},
			Args: []cli.Arg{{Name: "report", Required: true, Help: "Report written by --report"}},
			Run:  a.approve,
		},
	}
}

// bail prints a failure and the command to run next, and returns its exit
// code.
func (a *app) bail(code int, msg, next string) error {
	a.env.Stderr.Write([]byte("error: " + msg + "\n"))
	if next != "" {
		a.env.Stderr.Write([]byte("run: " + next + "\n"))
	}
	return &cli.ExitError{Code: code}
}

// writeFile replaces path through a temp file in the same directory, so a
// reader never sees a partial file and a symlink at path is replaced, not
// followed.
func writeFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".pin-*.tmp")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		mode := os.FileMode(0o644)
		if st, serr := os.Stat(path); serr == nil {
			mode = st.Mode().Perm()
		}
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

func splitList(s string) []string {
	var out []string
	for v := range strings.SplitSeq(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}
