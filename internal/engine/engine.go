// Package engine runs a command under a seccomp user-notification supervisor
// and reports what the process tree does.
package engine

import (
	"errors"
	"net/netip"

	"github.com/scoutbin/pin/internal/event"
)

var (
	ErrUnsupported   = errors.New("unsupported platform")
	ErrLandlock      = errors.New("landlock unavailable or insufficient")
	ErrNotFound      = errors.New("command not found")
	ErrNotExecutable = errors.New("command not executable")
	ErrBound         = errors.New("write bound cannot be established")
)

// Bound is the Landlock outer bound applied when enforcing.
type Bound struct {
	Writes []string // absolute paths writes are allowed beneath
	// Roots are the directories a missing write prefix may be widened up to.
	// A prefix under none of them widens one level at most, and never to "/".
	Roots    []string
	TCPPorts []uint16
	AnyPort  bool
}

type Config struct {
	Argv []string
	Env  []string
	Dir  string
	// OnEvent receives every event, serialized, in the order received.
	OnEvent func(event.Event)
	// Check denies an action with EPERM when it returns false. Nil observes only.
	Check func(event.Event) bool
	// Bound, when non-nil, is applied as a Landlock ruleset before the command starts.
	Bound *Bound
	// SensitiveFiles are held file targets whose reads are reported by an
	// engine that cannot see every read.
	SensitiveFiles []string
	// Resolvers are the DNS servers whose queries feed hostname learning and
	// are not reported. Nil reads the nameserver lines of /etc/resolv.conf.
	Resolvers []netip.AddrPort
}

type Result struct {
	ExitCode    int // the command's code, 128+N when signalled
	Coverage    event.Coverage
	Lost        int // notifications that could not be handled
	Leftover    []string
	Interrupted bool
	Notes       []string
}
