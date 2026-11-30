// Command firemon queries, designs and deploys firewall policy for
// Hillstone and PAN-OS devices.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"time"

	nterm "github.com/gatework/netops/term"

	"github.com/gatework/firemon/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := nterm.RunQuiet(ctx, os.Stdin, os.Stderr, run)
	stop()
	os.Exit(code)
}

func run(ctx context.Context) int {
	return cli.Run(ctx, os.Args[1:], cli.Deps{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Getenv: os.Getenv, Now: time.Now})
}
