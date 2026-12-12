package lock

import (
	"strings"

	"github.com/scoutbin/pin/internal/event"
)

var sensitiveFileTargets = []string{
	"~/.ssh/**", "~/.aws/**", "~/.npmrc", "~/.pypirc", "~/.docker/config.json", "~/.kube/config",
	"~/.gitconfig", "~/.git-credentials", "./.env*",
	"~/.config/gcloud/**", "~/.azure/**", "~/.config/doctl/**", "~/.oci/**",
	"~/.bashrc", "~/.bash_profile", "~/.bash_login", "~/.bash_logout", "~/.profile",
	"~/.zshrc", "~/.zshenv", "~/.zprofile", "~/.zlogin", "~/.zlogout", "~/.config/fish/config.fish",
	"/etc/profile", "/etc/profile.d/**", "/etc/bash.bashrc", "/etc/environment",
	"./.git/hooks/**",
	"./.github/workflows/**", "./.github/actions/**", "./.gitlab-ci.yml", "./.circleci/**", "./.travis.yml",
	"./.buildkite/**", "./Jenkinsfile", "./azure-pipelines.yml", "./bitbucket-pipelines.yml",
}

var sensitiveHosts = []string{"169.254.169.254", "fd00:ec2::254", "metadata.google.internal"}

var networkTools = map[string]bool{"curl": true, "wget": true, "nc": true}

var cacheDirs = []string{
	"$TMP", "~/.npm/_cacache", "~/.npm/_logs",
	"~/.local/share/pnpm/store", "~/.cache/pnpm", "~/.pnpm-store",
}

var builtinFiles = func() []*filePat {
	out := make([]*filePat, len(sensitiveFileTargets))
	for i, t := range sensitiveFileTargets {
		p, err := compileFile(t)
		if err != nil {
			panic("lock: invalid built-in sensitive target " + t)
		}
		out[i] = p
	}
	return out
}()

// CacheCollapse returns the collapsed pattern when the rooted literal path
// lies in a temp or package manager cache location.
func CacheCollapse(rooted string) (string, bool) {
	for _, d := range cacheDirs {
		if rooted == d || strings.HasPrefix(rooted, d+"/") {
			return d + "/**", true
		}
	}
	return "", false
}

// PnpmVersionSegment reports whether seg, found after `.pnpm`, is a
// `<name>@<version>` virtual store directory.
func PnpmVersionSegment(seg string) bool {
	return strings.LastIndexByte(seg, '@') > 0
}

// PackageDir reports whether the rooted literal path has the shape of an
// installed package directory (`.../node_modules/<name>` or
// `.../node_modules/@scope/<name>`).
func PackageDir(rooted string) bool {
	p := strings.Split(rooted, "/")
	n := len(p)
	switch {
	case n >= 2 && p[n-2] == "node_modules":
		return !strings.HasPrefix(p[n-1], "@")
	case n >= 3 && p[n-3] == "node_modules":
		return strings.HasPrefix(p[n-2], "@")
	}
	return false
}

func broad(p *filePat) bool {
	if p.root == "" || p.literalPrefix() > 0 || !p.globbed() {
		return false
	}
	return !(p.root == "$TMP" && len(p.segs) == 1 && p.segs[0].deep)
}

func sensitivePattern(a event.Action, t pattern) bool {
	switch p := t.(type) {
	case startPat:
		return sensitivePattern(a, p.prog)
	case netPat:
		if p.host == "*" || p.port == "*" {
			return true
		}
		for _, h := range sensitiveHosts {
			if p.covers(netPat{host: h, ip: !ValidHostname(h), port: p.port, udp: p.udp}) {
				return true
			}
		}
	case *filePat:
		if broad(p) {
			return true
		}
		if a == event.Start {
			name, lit := p.segs[len(p.segs)-1].literal()
			return lit && networkTools[name]
		}
		for _, s := range builtinFiles {
			if p.intersects(s) {
				return true
			}
		}
	}
	return false
}

// Sensitive reports whether e touches a sensitive target (section 5). An
// invalid entry counts as sensitive.
func Sensitive(e Entry) bool {
	c, err := compileEntry(e)
	if err != nil {
		return true
	}
	return sensitiveCompiled(e.Action, c)
}

func sensitiveCompiled(a event.Action, c compiled) bool {
	return sensitivePattern(a, c.target) || (c.dest != nil && sensitivePattern(a, c.dest))
}

// ApprovableTarget reports whether every target of e is a literal or exactly
// the output of a built-in collapse rule.
func ApprovableTarget(e Entry) bool {
	c, err := compileEntry(e)
	if err != nil {
		return false
	}
	for _, t := range []pattern{c.target, c.dest} {
		switch p := t.(type) {
		case startPat:
			if p.sub == AnySubcommand || !approvableFile(p.prog) {
				return false
			}
		case netPat:
			if p.wild() {
				return false
			}
		case *filePat:
			if !approvableFile(p) {
				return false
			}
		}
	}
	return true
}

func approvableFile(p *filePat) bool {
	segs := p.segs
	tail := len(segs) > 0 && segs[len(segs)-1].deep
	if tail {
		segs = segs[:len(segs)-1]
	}
	parts := make([]string, len(segs))
	for i, s := range segs {
		parts[i] = s.text()
		if s.glob() && (parts[i] != "*" || s.deep || i == 0 || parts[i-1] != ".pnpm") {
			return false
		}
	}
	if !tail {
		return true
	}
	dir := Rooted(p.root, parts)
	for _, d := range cacheDirs {
		if dir == d {
			return true
		}
	}
	return (p.root == "." && len(segs) == 1) || PackageDir(dir)
}
