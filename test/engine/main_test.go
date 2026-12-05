//go:build linux

package engine_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scoutbin/pin/internal/engine"
	"github.com/scoutbin/pin/internal/event"
)

func TestMain(m *testing.M) {
	engine.Shim()
	if len(os.Args) > 1 && os.Args[1] == helperMarker {
		os.Exit(helperMain(os.Args[2:]))
	}
	os.Exit(m.Run())
}

// workdir returns a fresh directory with symlinks resolved.
func workdir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// realPath resolves a program the way the engine reports it.
func realPath(t *testing.T, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		t.Fatal(err)
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

func run(t *testing.T, cfg engine.Config) (engine.Result, []event.Event, error) {
	t.Helper()
	var events []event.Event
	onEvent := cfg.OnEvent
	cfg.OnEvent = func(ev event.Event) {
		events = append(events, ev)
		if onEvent != nil {
			onEvent(ev)
		}
	}
	res, err := engine.Run(context.Background(), cfg)
	if errors.Is(err, engine.ErrLandlock) {
		t.Skipf("landlock unavailable: %v", err)
	}
	if len(res.Notes) > 0 {
		t.Logf("notes: %v", res.Notes)
	}
	return res, events, err
}

func shell(dir, script string) engine.Config {
	return engine.Config{Argv: []string{"sh", "-c", script}, Dir: dir}
}

// want describes events to find. Package, Phase, PkgDir, Dest and Subcommand must match
// exactly, Chain only when set. Exactly 0 means at least one; Absent means none.
type want struct {
	Action                 event.Action
	Path, Dest, Subcommand string
	Chain                  []string
	Package, Phase, PkgDir string
	Blocked                bool
	Exactly                int
	Absent                 bool
}

func (w want) matches(ev event.Event) bool {
	return ev.Action == w.Action && ev.Path == w.Path && ev.Dest == w.Dest && ev.Subcommand == w.Subcommand &&
		ev.Package == w.Package && ev.Phase == w.Phase && ev.PkgDir == w.PkgDir && ev.Blocked == w.Blocked &&
		(w.Chain == nil || strings.Join(ev.Chain, ">") == strings.Join(w.Chain, ">"))
}

func assertEvents(t *testing.T, events []event.Event, wants []want) {
	t.Helper()
	for _, w := range wants {
		n := 0
		for _, ev := range events {
			if w.matches(ev) {
				n++
			}
		}
		switch {
		case w.Absent && n != 0:
			t.Errorf("unexpected event %+v (%d times)", w, n)
		case w.Exactly > 0 && n != w.Exactly:
			t.Errorf("event %+v seen %d times, want %d\nall: %+v", w, n, w.Exactly, events)
		case !w.Absent && w.Exactly == 0 && n == 0:
			t.Errorf("event %+v not seen\nall: %+v", w, events)
		}
	}
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

func mustWrite(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}
