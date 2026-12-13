package comment_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const marker = "<!-- scoutbin/pin -->"

const sha = "0123456789abcdef0123456789abcdef01234567"

// Records every call and answers from canned files in $FAKE.
const fakeGH = `#!/usr/bin/env bash
echo "$*" >>"$FAKE/gh.log"
echo "$GH_TOKEN" >>"$FAKE/gh.token"
body=""
for a in "$@"; do
  case "$a" in
    body=@*) body=${a#body=@} ;;
  esac
done
case "$*" in
  *--paginate*) cat "$FAKE/list.tsv" ;;
  *) if [ -n "$body" ]; then cp "$body" "$FAKE/sent"; echo 99; else cat "$FAKE/current"; fi ;;
esac
`

// Records its argv one word per line and writes the canned body to the --comment path.
const fakePin = `#!/usr/bin/env bash
printf '%s\n' "$@" >"$FAKE/pin.args"
echo "${INPUT_TOKEN:-}" >"$FAKE/pin.token"
pwd >"$FAKE/pin.pwd"
prev=""
for a in "$@"; do
  [ "$prev" = --comment ] && cat "$FAKE/pin.out" >"$a"
  prev=$a
done
exit "$(cat "$FAKE/pin.code")"
`

func TestComment(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs bash")
	}
	hostile := marker + "\n```\nquote \" dollar $HOME tick ` $(id)\nline two\\n\n```\n"
	listed := "7\tgithub-actions[bot]\t" + marker + "\n"
	testcases := []struct {
		name       string
		env        map[string]string
		out        string // pin body, hostile when empty
		code       string // pin exit status
		list       string
		current    string
		noPin      bool
		wantStatus int
		wantErr    string
		wantAction string
		wantWrite  string // POST or PATCH, empty for none
		wantNoAPI  bool
		wantArgs   string // pin argv after the lock and report flags, empty to skip
	}{
		{name: "creates when none", wantAction: "created", wantWrite: "POST"},
		{name: "updates own comment", list: listed, current: "old\n", wantAction: "updated", wantWrite: "PATCH"},
		{name: "ignores a marker copied by another user", list: "7\tmallory\t" + marker + "\n8\tgithub-actions[bot]\thello\n", wantAction: "created", wantWrite: "POST"},
		{name: "custom author is matched", env: map[string]string{"INPUT_AUTHOR": "my-bot"}, list: "7\tmy-bot\t" + marker + "\n", current: "old", wantAction: "updated", wantWrite: "PATCH"},
		{name: "unchanged body makes no write", list: listed, current: strings.ReplaceAll(hostile, "\n", "\r\n"), wantAction: "unchanged"},
		{name: "fork skips the api", env: map[string]string{"HEAD_REPO": "fork/repo"}, wantAction: "skipped", wantNoAPI: true},
		{name: "deleted fork skips the api", env: map[string]string{"HEAD_REPO": ""}, wantAction: "skipped", wantNoAPI: true},
		{name: "pull_request_target is rejected", env: map[string]string{"EVENT_NAME": "pull_request_target"}, wantStatus: 1, wantErr: "pull_request_target gives a write token", wantNoAPI: true},
		{name: "findings exit 78 posts then fails", code: "78", wantStatus: 78, wantAction: "created", wantWrite: "POST"},
		{name: "wrapped command failure posts then fails", code: "3", wantStatus: 3, wantAction: "created", wantWrite: "POST"},
		{name: "pin failure 125 does not post", code: "125", wantStatus: 1, wantErr: "pin failed", wantNoAPI: true},
		{name: "missing marker fails", out: "no marker\n", wantStatus: 1, wantErr: "did not write a comment body", wantNoAPI: true},
		{name: "missing pin fails", noPin: true, wantStatus: 1, wantErr: "pin is not on PATH", wantNoAPI: true},
		{name: "invalid boolean fails", env: map[string]string{"INPUT_FAIL_ON_FINDINGS": "yes"}, wantStatus: 1, wantErr: "must be true or false", wantNoAPI: true},
		{name: "control characters in lock fail", env: map[string]string{"INPUT_LOCK": "pin.lock\nx"}, wantStatus: 1, wantErr: "control characters", wantNoAPI: true},
		{name: "empty run fails", env: map[string]string{"INPUT_RUN": "  "}, wantStatus: 1, wantErr: "run must not be empty", wantNoAPI: true},
		{name: "bad pr number fails", env: map[string]string{"PR_NUMBER": "5;id"}, wantStatus: 1, wantErr: "not a number", wantNoAPI: true},
		{name: "quoted run words stay whole", env: map[string]string{"INPUT_RUN": `npm run "build all" 'a $b' c\ d`}, wantAction: "created", wantWrite: "POST", wantArgs: "npm\nrun\nbuild all\na $b\nc d\n"},
		{name: "fail-on-findings is forwarded", env: map[string]string{"INPUT_FAIL_ON_FINDINGS": "true"}, wantAction: "created", wantWrite: "POST", wantArgs: "--fail-on-findings\n"},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "bin")
			work := filepath.Join(dir, "work")
			must(t, os.Mkdir(bin, 0o755))
			must(t, os.Mkdir(work, 0o755))
			must(t, os.WriteFile(filepath.Join(bin, "gh"), []byte(fakeGH), 0o755))
			if !tc.noPin {
				must(t, os.WriteFile(filepath.Join(bin, "pin"), []byte(fakePin), 0o755))
			}
			out := orDefault(tc.out, hostile)
			files := map[string]string{
				"pin.out":  out,
				"pin.code": orDefault(tc.code, "0"),
				"list.tsv": tc.list,
				"current":  tc.current,
				"output":   "",
			}
			for name, content := range files {
				must(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644))
			}
			env := map[string]string{
				"PATH":                    bin + string(os.PathListSeparator) + "/usr/bin:/bin",
				"FAKE":                    dir,
				"RUNNER_TEMP":             dir,
				"GITHUB_OUTPUT":           filepath.Join(dir, "output"),
				"GITHUB_REPOSITORY":       "o/r",
				"EVENT_NAME":              "pull_request",
				"HEAD_SHA":                sha,
				"HEAD_REPO":               "o/r",
				"PR_NUMBER":               "5",
				"INPUT_RUN":               "npm ci",
				"INPUT_WORKING_DIRECTORY": work,
				"INPUT_LOCK":              "pin.lock",
				"INPUT_FAIL_ON_FINDINGS":  "false",
				"INPUT_TOKEN":             "secret-token",
				"INPUT_AUTHOR":            "github-actions[bot]",
			}
			for k, v := range tc.env {
				env[k] = v
			}
			cmd := exec.Command("bash", scriptPath(t))
			for k, v := range env {
				cmd.Env = append(cmd.Env, k+"="+v)
			}
			combined, err := cmd.CombinedOutput()
			status := 0
			if err != nil {
				var ee *exec.ExitError
				if !errors.As(err, &ee) {
					t.Fatal(err)
				}
				status = ee.ExitCode()
			}
			if status != tc.wantStatus {
				t.Fatalf("status %d, want %d: %s", status, tc.wantStatus, combined)
			}
			if tc.wantErr != "" && !strings.Contains(string(combined), tc.wantErr) {
				t.Fatalf("output %q, want %q", combined, tc.wantErr)
			}

			log := read(t, filepath.Join(dir, "gh.log"))
			if tc.wantNoAPI && log != "" {
				t.Errorf("api called: %q", log)
			}
			if tc.wantWrite != "" {
				if !strings.Contains(log, "-X "+tc.wantWrite+" ") {
					t.Errorf("want %s, log %q", tc.wantWrite, log)
				}
				if sent := read(t, filepath.Join(dir, "sent")); sent != hostile {
					t.Errorf("sent %q, want %q", sent, hostile)
				}
			} else if strings.Contains(log, "-X ") {
				t.Errorf("unexpected write: %q", log)
			}
			if tc.wantAction != "" {
				o := read(t, filepath.Join(dir, "output"))
				if !strings.Contains(o, "action="+tc.wantAction+"\n") {
					t.Errorf("output %q, want action %s", o, tc.wantAction)
				}
				if !strings.Contains(o, "exit-code="+orDefault(tc.code, "0")+"\n") || !strings.Contains(o, "report="+filepath.Join(dir, "pin-report.json")+"\n") {
					t.Errorf("output %q lacks exit-code or report", o)
				}
				if got := strings.TrimSpace(read(t, filepath.Join(dir, "pin.pwd"))); !sameDir(t, got, work) {
					t.Errorf("pin ran in %q, want %q", got, work)
				}
				if got := read(t, filepath.Join(dir, "pin.args")); !strings.HasPrefix(got, "audit\n--lock\npin.lock\n--report\n"+filepath.Join(dir, "pin-report.json")+"\n--comment\n") {
					t.Errorf("pin args %q", got)
				}
			}
			if tc.wantArgs != "" {
				if got := read(t, filepath.Join(dir, "pin.args")); !strings.Contains(got, tc.wantArgs) {
					t.Errorf("pin args %q, want %q", got, tc.wantArgs)
				}
			}
			if !strings.Contains(read(t, filepath.Join(dir, "pin.args")), "\n--\n") && tc.wantAction != "" {
				t.Error("command is not separated by --")
			}
			if got := strings.TrimSpace(read(t, filepath.Join(dir, "pin.token"))); got != "" {
				t.Errorf("pin saw the token %q", got)
			}
			for _, tok := range strings.Fields(read(t, filepath.Join(dir, "gh.token"))) {
				if tok != "secret-token" {
					t.Errorf("gh token %q", tok)
				}
			}
		})
	}
}

func sameDir(t *testing.T, a, b string) bool {
	t.Helper()
	ra, err := filepath.EvalSymlinks(a)
	must(t, err)
	rb, err := filepath.EvalSymlinks(b)
	must(t, err)
	return ra == rb
}

func scriptPath(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs("../../comment/comment.sh")
	must(t, err)
	return p
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(b)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
