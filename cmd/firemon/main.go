// Command firemon queries, designs and deploys firewall policy for
// Hillstone and PAN-OS devices.
package main

import (
	"context"
	"os"

	"golang.org/x/term"

	"github.com/gatework/netops/bootstrap"

	"time"

	ncli "github.com/gatework/netops/cli"

	"github.com/gatework/firemon/internal/cli"
)

func main() {
	os.Exit(ncli.RunProcess(run))
}

func run(ctx context.Context) int {
	return cli.Run(ctx, os.Args[1:], cli.Deps{Program: os.Args[0], Interactive: term.IsTerminal(int(os.Stdin.Fd())), Environ: bootstrap.Environ(os.Environ()), Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Getenv: os.Getenv, Now: time.Now})
}
