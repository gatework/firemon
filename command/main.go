// Package command provides the shared process entry point for firemon.
package command

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"golang.org/x/term"

	"github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"

	"github.com/gatework/firemon/internal/cli"
)

// Main runs one Firemon invocation.
func Main(args []string) int {
	return ncli.RunAppProcessArgs("firemon", args, Commands, cli.BindResultSchema, func(ctx context.Context) int {
		env := bootstrap.Environ(os.Environ())
		// Review commands contain one shell-quoted executable token. The
		// suite binary alone would route a follow-up to the NetOps domain.
		program := os.Args[0]
		if filepath.Base(program) == "netops" {
			program = "firemon"
		}
		return cli.Run(ctx, args, cli.Deps{
			Program: program, Interactive: term.IsTerminal(int(os.Stdin.Fd())),
			Environ: env, Getenv: func(name string) string { return env[name] },
			Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Now: time.Now,
		})
	})
}

// Commands exposes a fresh tree for offline discovery without starting the application.
func Commands() *cobra.Command {
	root := cli.StartupCommands()
	return root
}
