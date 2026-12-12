//go:build linux

package engine_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/scoutbin/pin/internal/engine"
)

// BenchmarkRun measures whole engine runs in which the helper performs ops
// operations, and reports the cost per operation.
func BenchmarkRun(b *testing.B) {
	exe, err := os.Executable()
	if err != nil {
		b.Fatal(err)
	}
	testcases := []struct {
		kind string
		ops  int
	}{
		{"open", 2000},
		{"unlink", 2000},
		{"rename", 2000},
		{"exec", 100},
		{"udp", 2000},
	}
	for _, tc := range testcases {
		b.Run(tc.kind, func(b *testing.B) {
			dir, err := filepath.EvalSymlinks(b.TempDir())
			if err != nil {
				b.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Dir(benchPath(dir)), 0o755); err != nil {
				b.Fatal(err)
			}
			if err := os.WriteFile(benchPath(dir), nil, 0o644); err != nil {
				b.Fatal(err)
			}
			out := filepath.Join(dir, "out")
			cfg := engine.Config{Argv: []string{exe, helperMarker, "bench", out, tc.kind, strconv.Itoa(tc.ops), dir}, Dir: dir}
			for b.Loop() {
				res, err := engine.Run(context.Background(), cfg)
				if errors.Is(err, engine.ErrLandlock) {
					b.Skipf("landlock unavailable: %v", err)
				}
				if err != nil || res.ExitCode != 0 {
					b.Fatalf("exit %d, err %v", res.ExitCode, err)
				}
			}
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*tc.ops), "ns/item")
		})
	}
}
