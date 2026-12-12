//go:build darwin

package engine_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/scoutbin/pin/internal/engine"
	"github.com/scoutbin/pin/internal/event"
)

func workdir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// program writes an executable bash script and returns its path.
func program(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(workdir(t), "run.sh")
	if err := os.WriteFile(path, []byte("#!/bin/bash\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func execute(t *testing.T, argv []string, dir, home string) (engine.Result, []event.Event, error) {
	t.Helper()
	var events []event.Event
	res, err := engine.Run(context.Background(), engine.Config{
		Argv:           argv,
		Dir:            dir,
		Env:            []string{"PATH=/usr/bin:/bin", "HOME=" + home, "WORK=" + dir},
		OnEvent:        func(ev event.Event) { events = append(events, ev) },
		SensitiveFiles: []string{"~/.ssh/**"},
	})
	return res, events, err
}

type want struct {
	Action event.Action
	Path   string
	Chain  []string // checked when set
	Absent bool
}

func (w want) matches(ev event.Event) bool {
	return ev.Action == w.Action && ev.Path == w.Path && (w.Chain == nil || slices.Equal(ev.Chain, w.Chain))
}

func assertEvents(t *testing.T, events []event.Event, wants []want) {
	t.Helper()
	for _, w := range wants {
		found := slices.ContainsFunc(events, w.matches)
		if w.Absent && found {
			t.Errorf("unexpected event %+v", w)
		}
		if !w.Absent && !found {
			t.Errorf("event %+v not seen\nall: %+v", w, events)
		}
	}
}

func TestRunObserves(t *testing.T) {
	work, home := workdir(t), workdir(t)
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{filepath.Join(home, ".ssh", "id"), filepath.Join(work, "plain.txt")} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	script := program(t, `
echo hi > "$WORK/a.txt"
mv "$WORK/a.txt" "$WORK/b.txt"
unlink "$WORK/b.txt"
( echo sub > "$WORK/sub.txt" )
cat "$WORK/plain.txt" "$HOME/.ssh/id" > /dev/null
/usr/bin/curl --version > /dev/null
`)

	testcases := []struct {
		name  string
		wants []want
	}{
		{"writes and deletes", []want{
			{Action: event.Write, Path: work + "/a.txt", Chain: []string{script}},
			{Action: event.Delete, Path: work + "/a.txt", Chain: []string{script, "/bin/mv"}},
			{Action: event.Write, Path: work + "/b.txt", Chain: []string{script, "/bin/mv"}},
			{Action: event.Delete, Path: work + "/b.txt", Chain: []string{script, "/bin/unlink"}},
		}},
		{"forked child without exec", []want{
			{Action: event.Write, Path: work + "/sub.txt", Chain: []string{script}},
		}},
		{"starts with the parent chain", []want{
			{Action: event.Start, Path: "/usr/bin/curl", Chain: []string{script}},
			{Action: event.Start, Path: "/bin/cat", Chain: []string{script}},
			{Action: event.Start, Path: script, Absent: true},
		}},
		{"only sensitive reads", []want{
			{Action: event.Read, Path: home + "/.ssh/id", Chain: []string{script, "/bin/cat"}},
			{Action: event.Read, Path: work + "/plain.txt", Absent: true},
		}},
	}

	res, events, err := execute(t, []string{script}, work, home)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || !res.Coverage.File || !res.Coverage.Process || res.Coverage.Network {
		t.Errorf("result = %+v", res)
	}
	if !slices.Contains(res.Notes, "network not observed on macOS") {
		t.Errorf("notes = %v", res.Notes)
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) { assertEvents(t, events, tc.wants) })
	}
}

func TestRunExitCode(t *testing.T) {
	testcases := []struct {
		name string
		body string
		want int
	}{
		{"exit status", "exit 7\n", 7},
		{"killed by signal", "kill -KILL $$\n", 128 + 9},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			res, _, err := execute(t, []string{program(t, tc.body)}, workdir(t), workdir(t))
			if err != nil {
				t.Fatal(err)
			}
			if res.ExitCode != tc.want || !res.Coverage.File || !res.Coverage.Process {
				t.Errorf("result = %+v, want exit %d with file and process coverage", res, tc.want)
			}
		})
	}
}

func TestRunIncomplete(t *testing.T) {
	testcases := []struct {
		name string
		body string
		note string
	}{
		{"process outlives the command", "sleep 2 >/dev/null 2>&1 &\n", "still running after the command exited"},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			res, _, err := execute(t, []string{program(t, tc.body)}, workdir(t), workdir(t))
			if err != nil {
				t.Fatal(err)
			}
			if res.Coverage.File || res.Coverage.Process {
				t.Errorf("coverage = %+v, want incomplete", res.Coverage)
			}
			if !slices.ContainsFunc(res.Notes, func(n string) bool { return strings.Contains(n, tc.note) }) {
				t.Errorf("notes = %v, want one containing %q", res.Notes, tc.note)
			}
		})
	}
}

func TestRunLaunchErrors(t *testing.T) {
	plain := filepath.Join(workdir(t), "plain")
	if err := os.WriteFile(plain, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	testcases := []struct {
		name string
		cfg  engine.Config
		want error
	}{
		{"not found", engine.Config{Argv: []string{"pin-no-such-command"}}, engine.ErrNotFound},
		{"not executable", engine.Config{Argv: []string{plain}}, engine.ErrNotExecutable},
		{"enforce check", engine.Config{Argv: []string{"true"}, Check: func(event.Event) bool { return true }}, engine.ErrUnsupported},
		{"enforce bound", engine.Config{Argv: []string{"true"}, Bound: &engine.Bound{}}, engine.ErrUnsupported},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := engine.Run(context.Background(), tc.cfg); !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestRunConcurrentRunsStaySeparate(t *testing.T) {
	type run struct {
		work   string
		events []event.Event
	}
	runs := []*run{{work: workdir(t)}, {work: workdir(t)}}
	script := program(t, "sleep 1\necho x > \"$WORK/own.txt\"\n")
	var wg sync.WaitGroup
	for _, r := range runs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, r.events, _ = execute(t, []string{script}, r.work, workdir(t))
		}()
	}
	wg.Wait()
	for i, r := range runs {
		other := runs[1-i].work
		assertEvents(t, r.events, []want{
			{Action: event.Write, Path: r.work + "/own.txt"},
			{Action: event.Write, Path: other + "/own.txt", Absent: true},
		})
	}
}

func TestRunIgnoresMarkerReadsOfTheCommand(t *testing.T) {
	work, home := workdir(t), workdir(t)
	tmp, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	script := program(t, `
cat `+tmp+`/pin-*/end > /dev/null
sleep 2
echo late > "$WORK/late.txt"
`)
	var events []event.Event
	res, err := engine.Run(context.Background(), engine.Config{
		Argv:           []string{script},
		Dir:            work,
		Env:            []string{"PATH=/usr/bin:/bin", "HOME=" + home, "WORK=" + work},
		OnEvent:        func(ev event.Event) { events = append(events, ev) },
		SensitiveFiles: []string{tmp + "/pin-*/end"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 {
		t.Errorf("exit code = %d", res.ExitCode)
	}
	assertEvents(t, events, []want{{Action: event.Write, Path: work + "/late.txt"}})
}

// namedShell copies the system shell under name, so the kernel log names the
// process after it.
func namedShell(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(workdir(t), name)
	src, err := os.ReadFile("/bin/sh")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, src, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("/usr/bin/codesign", "-s", "-", "-f", path).CombinedOutput(); err != nil {
		t.Fatalf("codesign: %v: %s", err, out)
	}
	return path
}

func TestRunAttributesHostileNames(t *testing.T) {
	testcases := []struct {
		name      string
		process   string
		file      string
		ambiguous bool
	}{
		{"spaces", "a b  c", "d e", false},
		{"allow in process name", "x allow y", "f", false},
		{"pid-like process name", "p(1)", "f", false},
		{"pid and allow in process name", "p(1) allow x", "f", false},
		{"allow in file name", "p", "f allow y", false},
		{"parentheses in file name", "p", "f(3) allow x", false},
		{"report in process name", "p(1) allow file-write-data x", "f", true},
		{"report in file name", "p", "f(3) allow file-write-create x", true},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			work := workdir(t)
			target := filepath.Join(work, tc.file)
			argv := []string{namedShell(t, tc.process), "-c", `: > "$1"`, "sh", target}
			res, events, err := execute(t, argv, work, workdir(t))
			if err != nil {
				t.Fatal(err)
			}
			wrote := slices.ContainsFunc(events, want{Action: event.Write, Path: target}.matches)
			noted := slices.ContainsFunc(res.Notes, func(n string) bool { return strings.Contains(n, "ambiguously") })
			if tc.ambiguous {
				if res.Coverage.File || !noted {
					t.Errorf("coverage = %+v, notes = %v, want incomplete with an ambiguity note", res.Coverage, res.Notes)
				}
				return
			}
			if !wrote || !res.Coverage.File || noted {
				t.Errorf("wrote = %v, coverage = %+v, notes = %v", wrote, res.Coverage, res.Notes)
			}
		})
	}
}
