package lock

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/scoutbin/pin/internal/event"
)

// WritePrefixes returns the rooted literal prefix of every write, move and
// delete target, for the Landlock write bound.
func WritePrefixes(l *Lock) []string {
	set := map[string]bool{}
	for _, e := range l.Entries {
		if e.Action != event.Write && e.Action != event.Move && e.Action != event.Delete {
			continue
		}
		for _, t := range []string{e.Target, e.Dest} {
			if t == "" {
				continue
			}
			p, err := compileFile(t)
			if err != nil {
				continue
			}
			parts := make([]string, p.literalPrefix())
			for i := range parts {
				parts[i] = p.segs[i].text()
			}
			set[Rooted(p.root, parts)] = true
		}
	}
	return slices.Sorted(maps.Keys(set))
}

// Ports returns the TCP connect ports of the lock. any is set when a `*`
// port allows every port.
func Ports(l *Lock) (ports []uint16, any bool) {
	set := map[uint16]bool{}
	for _, e := range l.Entries {
		if e.Action != event.Connect || strings.HasSuffix(e.Target, "/udp") {
			continue
		}
		p, err := compileNet(e.Target)
		if err != nil {
			continue
		}
		if p.port == "*" {
			any = true
			continue
		}
		n, _ := strconv.ParseUint(p.port, 10, 16)
		set[uint16(n)] = true
	}
	return slices.Sorted(maps.Keys(set)), any
}
