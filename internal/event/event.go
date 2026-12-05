// Package event defines what the engine observes, before normalisation into
// lock entries.
package event

import "net/netip"

// Action is what a process did. The set matches the lock's actions.
type Action string

const (
	Connect Action = "connect"
	Start   Action = "start"
	Read    Action = "read"
	Write   Action = "write"
	Move    Action = "move"
	Delete  Action = "delete"
)

// Category is the event class an action belongs to.
type Category string

const (
	Network Category = "network"
	Process Category = "process"
	File    Category = "file"
)

// Categories lists every category in canonical order.
var Categories = []Category{Network, Process, File}

// OmittedPaths are device files whose writes are never recorded, so enforce
// always allows them.
var OmittedPaths = []string{"/dev/null", "/dev/tty", "/dev/random", "/dev/urandom"}

// Category returns the category of a.
func (a Action) Category() Category {
	switch a {
	case Connect:
		return Network
	case Start:
		return Process
	default:
		return File
	}
}

// Event is one observed action of the pinned process tree. Paths are
// absolute and cleaned; normalisation to lock roots happens later.
type Event struct {
	Action Action

	// Path is the file for file actions, the source for Move, and the
	// started program for Start.
	Path string
	// Subcommand is the subcommand a started program was given, when it has
	// the shape of one (see Subcommand).
	Subcommand string
	// Dest is the destination of a Move.
	Dest string

	// Host is set only when the engine read the DNS reply that produced IP.
	Host  string
	IP    netip.Addr
	Port  uint16
	Proto string // "tcp" or "udp"

	// Chain holds absolute program paths from the attribution root to the
	// acting process. For Start it ends at the parent.
	Chain []string

	// Package and Phase are empty when unattributed. PkgDir is the
	// package's absolute directory when attributed.
	Package string
	Phase   string
	PkgDir  string

	// Blocked is set when enforce denied the action.
	Blocked bool
}

// Coverage tells which categories were fully observed.
type Coverage struct {
	Network bool
	File    bool
	Process bool
}

// Full reports whether every category was observed.
func (c Coverage) Full() bool { return c.Network && c.File && c.Process }
