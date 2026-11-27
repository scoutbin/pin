package main

import (
	_ "embed"
	"os"

	"github.com/scoutbin/pin/internal/app"
	"github.com/scoutbin/pin/internal/engine"
	"github.com/scoutbin/spine"
	"github.com/scoutbin/spine/term"
)

//go:embed spine.json
var manifest []byte

func main() {
	engine.Shim()
	env := spine.OSEnv()
	deps := app.Deps{Run: engine.Run, Stdin: os.Stdin, Interactive: term.IsTerminal(os.Stdin)}
	os.Exit(spine.Run(spine.MustLoad(manifest), env, os.Args[1:], app.Commands(env, deps)...))
}
