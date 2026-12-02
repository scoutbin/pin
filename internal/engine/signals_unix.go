//go:build (linux && (amd64 || arm64)) || darwin

package engine

import (
	"context"
	"os"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

func exitCode(ps *os.ProcessState) int {
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return ps.ExitCode()
}

func forwardSignals(ctx context.Context, sigs <-chan os.Signal, pid int, interrupted *atomic.Bool, stop <-chan struct{}) {
	done := ctx.Done()
	for {
		select {
		case sig := <-sigs:
			interrupted.Store(true)
			unix.Kill(pid, sig.(syscall.Signal))
		case <-done:
			interrupted.Store(true)
			unix.Kill(pid, syscall.SIGTERM)
			done = nil
		case <-stop:
			return
		}
	}
}
