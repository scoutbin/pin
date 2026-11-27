// Package normalize turns observed events into lock entries: rooted paths,
// program names, network targets, collapse and omit rules.
package normalize

import (
	"path"
	"strconv"
	"strings"

	"github.com/scoutbin/pin/internal/event"
	"github.com/scoutbin/pin/internal/lock"
)

// Context holds the absolute, cleaned directories that become lock roots.
type Context struct {
	Workspace, Home, Tmp string
}

var omitted = map[string]bool{"/dev/null": true, "/dev/tty": true, "/dev/random": true, "/dev/urandom": true}

func inside(abs, dir string) bool {
	return (dir == "/" && strings.HasPrefix(abs, "/")) || abs == dir || strings.HasPrefix(abs, dir+"/")
}

// split returns the longest matching root of abs and the segments below it.
func (c Context) split(abs string) (root string, segs []string) {
	root, best := "/", "/"
	for _, r := range []struct{ name, dir string }{{".", c.Workspace}, {"$TMP", c.Tmp}, {"~", c.Home}} {
		if r.dir != "" && len(r.dir) > len(best) && inside(abs, r.dir) {
			root, best = r.name, r.dir
		}
	}
	rel := strings.TrimPrefix(strings.TrimPrefix(abs, best), "/")
	if rel == "" {
		return root, nil
	}
	return root, strings.Split(rel, "/")
}

// held builds a target from segments. With wildcard, a pnpm virtual store
// version segment becomes `*`.
func held(root string, segs []string, wildcard bool) string {
	parts := make([]string, len(segs))
	for i, s := range segs {
		parts[i] = lock.EscapeLiteral(s)
		if wildcard && i > 0 && segs[i-1] == ".pnpm" && lock.PnpmVersionSegment(s) {
			parts[i] = "*"
		}
	}
	return lock.Rooted(root, parts)
}

// program names a started program or chain member: workspace-relative inside
// the workspace, the basename elsewhere.
func (c Context) program(abs string, wildcard bool) (plain, target string) {
	if root, segs := c.split(abs); root == "." && len(segs) > 0 {
		return lock.Rooted(".", segs), held(".", segs, wildcard)
	}
	b := path.Base(abs)
	return b, lock.EscapeLiteral(b)
}

func host(h string) string {
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if lock.ValidHostname(h) {
		return h
	}
	return ""
}

func networkTarget(ev event.Event) (string, bool) {
	h := host(ev.Host)
	if h == "" {
		if !ev.IP.IsValid() {
			return "", false
		}
		ip := ev.IP.Unmap().WithZone("")
		h = ip.String()
		if ip.Is6() {
			h = "[" + h + "]"
		}
	}
	t := h + ":" + strconv.Itoa(int(ev.Port))
	if ev.Proto == "udp" {
		t += "/udp"
	}
	return t, true
}

// filePath returns the lock target of an absolute path, collapsed when
// collapse is set.
func (c Context) filePath(ev event.Event, abs string, collapse bool) string {
	root, segs := c.split(abs)
	if !collapse || ev.Action == event.Read {
		return held(root, segs, collapse)
	}
	if p, ok := lock.CacheCollapse(lock.Rooted(root, segs)); ok {
		return p
	}
	if ev.PkgDir != "" && inside(abs, ev.PkgDir) {
		pr, ps := c.split(ev.PkgDir)
		if lock.PackageDir(lock.Rooted(pr, ps)) {
			return held(pr, ps, true) + "/**"
		}
	}
	if ev.Package == "" && root == "." && len(segs) > 1 {
		lit := lock.Entry{Action: event.Write, Target: held(root, segs, false), Package: "p", Phase: "p", Chain: []string{"p"}}
		if !lock.Sensitive(lit) {
			return held(root, segs[:1], false) + "/**"
		}
	}
	return held(root, segs, true)
}

func (c Context) build(ev event.Event, collapse bool) (lock.Entry, bool) {
	e := lock.Entry{Action: ev.Action, Package: lock.Unattributed, Phase: lock.NoPhase}
	if ev.Package != "" {
		e.Package = ev.Package
		if ev.Phase != "" {
			e.Phase = ev.Phase
		}
	}
	for _, m := range ev.Chain {
		plain, _ := c.program(m, false)
		e.Chain = append(e.Chain, plain)
	}
	switch ev.Action {
	case event.Connect:
		t, ok := networkTarget(ev)
		if !ok {
			return e, false
		}
		e.Target = t
	case event.Start:
		_, e.Target = c.program(ev.Path, collapse)
	default:
		if ev.Action != event.Move && ev.Action != event.Read && omitted[ev.Path] {
			return e, false
		}
		e.Target = c.filePath(ev, ev.Path, collapse)
		if ev.Action == event.Move {
			e.Dest = c.filePath(ev, ev.Dest, collapse)
		}
	}
	e.Sensitive = lock.Sensitive(e)
	return e, true
}

// Entry converts ev to its lock entry after collapse rules. It reports false
// for omitted events.
func (c Context) Entry(ev event.Event) (lock.Entry, bool) { return c.build(ev, true) }

// Literal converts ev without collapse rules, so a hand-written literal
// entry can be matched before the collapsed form is.
func (c Context) Literal(ev event.Event) (lock.Entry, bool) { return c.build(ev, false) }

// Resolve turns a rooted literal lock path back into an absolute path. It
// returns "" for a path that is not rooted.
func (c Context) Resolve(target string) string {
	for _, r := range []struct{ name, dir string }{{".", c.Workspace}, {"$TMP", c.Tmp}, {"~", c.Home}} {
		if target == r.name {
			return r.dir
		}
		if rest, ok := strings.CutPrefix(target, r.name+"/"); ok {
			return path.Join(r.dir, rest)
		}
	}
	if strings.HasPrefix(target, "/") {
		return target
	}
	return ""
}
