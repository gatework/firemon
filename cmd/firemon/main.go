// Command firemon queries, designs and deploys firewall policy for
// Hillstone, PAN-OS and Alibaba Cloud Firewall.
package main

import (
	"context"
	"os"
	"time"

	"golang.org/x/term"

	"github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"

	"github.com/gatework/firemon/internal/cli"
)

func main() {
	os.Exit(ncli.RunAppProcess("firemon", cli.StartupCommands, cli.BindResultSchema, func(ctx context.Context) int {
		env := bootstrap.Environ(os.Environ())
		return cli.Run(ctx, os.Args[1:], cli.Deps{
			Program: os.Args[0], Interactive: term.IsTerminal(int(os.Stdin.Fd())),
			Environ: env, Getenv: func(name string) string { return env[name] },
			Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Now: time.Now,
		})
	}))
}
