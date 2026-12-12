//go:build linux

package engine_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	benchDepth   = 8
	benchEnvVars = 150
)

// benchPath is the deep path the unlink and rename scenarios work on.
func benchPath(dir string) string {
	return filepath.Join(dir, strings.Repeat("d/", benchDepth), "f")
}

// benchHelper performs n operations of one kind, for the benchmarks to
// divide the run time by.
func benchHelper(kind, count, dir string) {
	n, _ := strconv.Atoi(count)
	switch kind {
	case "open":
		for range n {
			if fd, err := unix.Open("/etc/passwd", unix.O_RDONLY, 0); err == nil {
				unix.Close(fd)
			}
		}
	case "unlink":
		for range n {
			unix.Unlink(benchPath(dir))
		}
	case "rename":
		a, b := benchPath(dir), benchPath(dir)+".moved"
		for range n / 2 {
			unix.Rename(a, b)
			unix.Rename(b, a)
		}
	case "exec":
		env := os.Environ()
		for i := range benchEnvVars {
			env = append(env, fmt.Sprintf("BENCH_VAR_%d=%s", i, strings.Repeat("x", 64)))
		}
		for range n {
			cmd := exec.Command("/bin/true")
			cmd.Env = env
			cmd.Run()
		}
	case "udp":
		dest := inet4("127.0.0.1:9")
		fd, _ := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
		for range n {
			unix.Sendto(fd, []byte("ping"), 0, dest)
		}
	}
}
