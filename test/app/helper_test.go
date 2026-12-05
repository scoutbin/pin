package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scoutbin/pin/internal/app"
	"github.com/scoutbin/pin/internal/engine"
	"github.com/scoutbin/pin/internal/event"
	"github.com/scoutbin/pin/internal/report"
	"github.com/scoutbin/spine"
	"github.com/scoutbin/spine/term"
)

const manifest = `{"name":"pin","repo":"scoutbin/pin","summary":"Audit system behaviour in a lockfile","license":"Apache-2.0"}`

const header = "pin-lock 1 observed=network,process,file\n"

var full = event.Coverage{Network: true, File: true, Process: true}

// fakeEngine plays scripted events and a scripted result, denying events the
// way the real engine does when Check says no.
type fakeEngine struct {
	events []event.Event
	res    engine.Result
	err    error

	calls int
	got   engine.Config
}

func (f *fakeEngine) run(_ context.Context, cfg engine.Config) (engine.Result, error) {
	f.calls++
	f.got = cfg
	if f.err != nil {
		return engine.Result{}, f.err
	}
	for _, ev := range f.events {
		if cfg.Check != nil && !cfg.Check(ev) {
			ev.Blocked = true
		}
		cfg.OnEvent(ev)
	}
	return f.res, nil
}

type harness struct {
	t                   *testing.T
	root, ws, home, tmp string
	engine              *fakeEngine
	stdin               string
	interactive         bool
	color               bool
}

// newHarness lays out a workspace, a home and a temp directory side by side
// and makes them the process's view of the world.
func newHarness(t *testing.T) *harness {
	t.Helper()
	real, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.ToSlash(real)
	h := &harness{t: t, root: root, ws: root + "/work", home: root + "/home", tmp: root + "/tmp",
		engine: &fakeEngine{res: engine.Result{Coverage: full}}}
	for _, d := range []string{h.ws, h.home, h.tmp} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// os.UserHomeDir and os.TempDir read USERPROFILE and TMP on Windows.
	for _, key := range []string{"HOME", "USERPROFILE"} {
		t.Setenv(key, h.home)
	}
	for _, key := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(key, h.tmp)
	}
	t.Setenv("GITHUB_STEP_SUMMARY", "")
	t.Chdir(h.ws)
	return h
}

type result struct {
	code           int
	stdout, stderr string
}

func (h *harness) run(args ...string) result {
	h.t.Helper()
	var stdout, stderr bytes.Buffer
	env := spine.Env{
		Stdout:    &stdout,
		Stderr:    &stderr,
		LookupEnv: os.LookupEnv,
		Detect:    func(bool, bool) term.Mode { return term.Mode{Color: h.color} },
	}
	deps := app.Deps{Run: h.engine.run, Stdin: strings.NewReader(h.stdin), Interactive: h.interactive}
	code := spine.Run(spine.MustLoad([]byte(manifest)), env, args, app.Commands(env, deps)...)
	return result{code, stdout.String(), stderr.String()}
}

func (h *harness) path(name string) string { return filepath.Join(h.ws, name) }

func (h *harness) write(name, content string) {
	h.t.Helper()
	if err := os.WriteFile(h.path(name), []byte(content), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) read(name string) string {
	h.t.Helper()
	data, err := os.ReadFile(h.path(name))
	if err != nil {
		h.t.Fatal(err)
	}
	return string(data)
}

func (h *harness) exists(name string) bool {
	_, err := os.Stat(h.path(name))
	return err == nil
}

func (h *harness) lock(lines ...string) {
	h.t.Helper()
	h.write("pin.lock", header+strings.Join(append(lines, ""), "\n"))
}

func (h *harness) report(name string) report.Report {
	h.t.Helper()
	var rep report.Report
	if err := json.Unmarshal([]byte(h.read(name)), &rep); err != nil {
		h.t.Fatal(err)
	}
	return rep
}

// entries lists the files of the workspace, to prove nothing else was written.
func (h *harness) entries() []string {
	h.t.Helper()
	list, err := os.ReadDir(h.ws)
	if err != nil {
		h.t.Fatal(err)
	}
	var names []string
	for _, e := range list {
		names = append(names, e.Name())
	}
	return names
}

var rc = "." + "npmrc"

var (
	node = "/usr/local/bin/node"
	sh   = "/usr/bin/sh"
)

func (h *harness) pkgDir(name string) string { return h.ws + "/node_modules/" + name }

func attributed(ev event.Event, pkg, phase, dir string) event.Event {
	ev.Package, ev.Phase, ev.PkgDir = pkg, phase, dir
	return ev
}

func connect(host string, port uint16, chain ...string) event.Event {
	return event.Event{Action: event.Connect, Host: host, Port: port, Proto: "tcp", Chain: chain}
}

func udp(ev event.Event) event.Event {
	ev.Proto = "udp"
	return ev
}

func fileEvent(a event.Action, path string, chain ...string) event.Event {
	return event.Event{Action: a, Path: path, Chain: chain}
}

func start(prog string, chain ...string) event.Event {
	return event.Event{Action: event.Start, Path: prog, Chain: chain}
}
