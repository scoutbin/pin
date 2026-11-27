package pkgs_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/scoutbin/pin/internal/pkgs"
)

const npmV3 = `{
  "name": "app",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app"},
    "node_modules/esbuild": {"version": "0.19.0"},
    "node_modules/@esbuild/linux-x64": {"version": "0.19.0"},
    "node_modules/a/node_modules/nested": {"version": "1.0.0"},
    "node_modules/alias": {"name": "real-name", "version": "1.0.0"},
    "packages/member": {"name": "member"}
  }
}`

const pnpmV9 = `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      esbuild:
        specifier: ^0.19.0
        version: 0.19.0

  packages/member:
    dependencies: {}

packages:

  '@esbuild/linux-x64@0.19.0':
    resolution: {integrity: sha512-x}

  esbuild@0.19.0:
    resolution: {integrity: sha512-y}

snapshots:

  '@esbuild/linux-x64@0.19.0': {}

  react-dom@18.2.0(react@18.2.0):
    dependencies:
      react: 18.2.0
`

const pnpmV6 = `lockfileVersion: '6.0'

packages:

  /@scope/name@1.0.0(peer@2.0.0):
    resolution: {integrity: sha512-x}

  /left-pad@1.3.0:
    resolution: {integrity: sha512-y}
`

func TestInstalled(t *testing.T) {
	testcases := []struct {
		name    string
		files   map[string]string
		present []string
		absent  []string
	}{
		{"npm lock v3", map[string]string{"package-lock.json": npmV3},
			[]string{"app", "esbuild", "@esbuild/linux-x64", "nested", "alias", "real-name", "member"},
			[]string{"evil", "node_modules/esbuild", ""}},
		{"pnpm v9 with importers", map[string]string{
			"pnpm-lock.yaml":               pnpmV9,
			"package.json":                 `{"name": "root-app"}`,
			"packages/member/package.json": `{"name": "member-app"}`},
			[]string{"esbuild", "@esbuild/linux-x64", "react-dom", "root-app", "member-app"},
			[]string{"react", "peer", "evil"}},
		{"pnpm v6 slash keys", map[string]string{"pnpm-lock.yaml": pnpmV6},
			[]string{"@scope/name", "left-pad"},
			[]string{"peer", "peer@2.0.0", "left-pad@1.3.0"}},
		{"both lockfiles are unioned", map[string]string{"package-lock.json": npmV3, "pnpm-lock.yaml": pnpmV6},
			[]string{"esbuild", "left-pad"}, nil},
		{"importer path escaping the workspace is ignored", map[string]string{
			"pnpm-lock.yaml": "importers:\n\n  ../outside:\n    dependencies: {}\n"},
			nil, []string{"outside-app"}},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "ws")
			outside := filepath.Join(root, "outside")
			for name, body := range tc.files {
				p := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.MkdirAll(outside, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(outside, "package.json"), []byte(`{"name":"outside-app"}`), 0o644); err != nil {
				t.Fatal(err)
			}
			installed, err := pkgs.Installed(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range tc.present {
				if !installed(p) {
					t.Errorf("%q not installed", p)
				}
			}
			for _, p := range tc.absent {
				if installed(p) {
					t.Errorf("%q installed", p)
				}
			}
		})
	}
}

func TestInstalledErrors(t *testing.T) {
	testcases := []struct {
		name    string
		files   map[string]string
		wantErr error
	}{
		{"no lockfile", map[string]string{"package.json": `{"name":"app"}`}, pkgs.ErrNoLockfile},
		{"empty workspace", nil, pkgs.ErrNoLockfile},
		{"invalid json", map[string]string{"package-lock.json": `{"packages": `}, nil},
		{"npm lock v1 has no packages", map[string]string{"package-lock.json": `{"lockfileVersion":1,"dependencies":{"a":{}}}`}, nil},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, body := range tc.files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			installed, err := pkgs.Installed(dir)
			if err == nil || installed != nil {
				t.Fatalf("got %v, %v; want an error", installed != nil, err)
			}
			if errors.Is(err, pkgs.ErrNoLockfile) != (tc.wantErr != nil) {
				t.Fatalf("ErrNoLockfile = %v for %v", errors.Is(err, pkgs.ErrNoLockfile), err)
			}
		})
	}
}
