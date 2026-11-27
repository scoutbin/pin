// Package pkgs reads which packages are installed from the lockfiles of a
// workspace.
package pkgs

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// ErrNoLockfile means staleness cannot be judged: the workspace has neither
// package-lock.json nor pnpm-lock.yaml.
var ErrNoLockfile = errors.New("no package-lock.json or pnpm-lock.yaml")

// Installed returns a lookup of the package names in the workspace's
// lockfiles, plus the root package and workspace members.
func Installed(workspace string) (func(string) bool, error) {
	names := map[string]bool{}
	found := false
	for _, r := range []struct {
		file  string
		parse func(string, []byte, map[string]bool) error
	}{{"package-lock.json", npmNames}, {"pnpm-lock.yaml", pnpmNames}} {
		data, err := os.ReadFile(filepath.Join(workspace, r.file))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if err := r.parse(workspace, data, names); err != nil {
			return nil, fmt.Errorf("%s: %w", r.file, err)
		}
		found = true
	}
	if !found {
		return nil, ErrNoLockfile
	}
	addManifestName(workspace, names)
	return func(p string) bool { return names[p] }, nil
}

func addManifestName(dir string, names map[string]bool) {
	data, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return
	}
	var m struct{ Name string }
	if json.Unmarshal(data, &m) == nil && m.Name != "" {
		names[m.Name] = true
	}
}

func npmNames(_ string, data []byte, names map[string]bool) error {
	var lf struct {
		Packages map[string]struct{ Name string } `json:"packages"`
	}
	if err := json.Unmarshal(data, &lf); err != nil {
		return err
	}
	if lf.Packages == nil {
		return errors.New("no packages section: lockfileVersion 2 or 3 required")
	}
	for key, p := range lf.Packages {
		if p.Name != "" {
			names[p.Name] = true
		}
		if i := strings.LastIndex(key, "node_modules/"); i >= 0 {
			names[key[i+len("node_modules/"):]] = true
		}
	}
	return nil
}

func yamlKey(line string) string {
	s := strings.TrimSpace(line)
	if s == "" || s[0] == '#' {
		return ""
	}
	if q := s[0]; q == '\'' || q == '"' {
		if end := strings.IndexByte(s[1:], q); end >= 0 {
			return s[1 : end+1]
		}
		return ""
	}
	if i := strings.Index(s, ": "); i >= 0 {
		return s[:i]
	}
	return strings.TrimSuffix(s, ":")
}

// pnpmName extracts the package name from a packages or snapshots key such
// as `/@scope/name@1.0.0(peer@2.0.0)` or `name@1.0.0`.
func pnpmName(key string) string {
	key = strings.TrimPrefix(key, "/")
	if i := strings.IndexByte(key, '('); i >= 0 {
		key = key[:i]
	}
	if i := strings.LastIndexByte(key, '@'); i > 0 {
		return key[:i]
	}
	return ""
}

func pnpmNames(workspace string, data []byte, names map[string]bool) error {
	section := ""
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case line[0] != ' ':
			section = strings.TrimSuffix(strings.TrimSpace(line), ":")
		case strings.HasPrefix(line, "  ") && line[2] != ' ':
			switch section {
			case "packages", "snapshots":
				if n := pnpmName(yamlKey(line)); n != "" {
					names[n] = true
				}
			case "importers":
				if dir := yamlKey(line); filepath.IsLocal(dir) {
					addManifestName(filepath.Join(workspace, dir), names)
				}
			}
		}
	}
	return sc.Err()
}
