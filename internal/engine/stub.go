//go:build !(linux && (amd64 || arm64))

package engine

import "context"

func Run(context.Context, Config) (Result, error) { return Result{}, ErrUnsupported }

// Shim is a no-op on unsupported platforms.
func Shim() {}
