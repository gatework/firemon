// Command firemon queries, designs and deploys firewall policy for
// Hillstone and PAN-OS devices.
package main

import (
	"context"
	"os"
	"strings"

	"time"

	"github.com/spf13/cobra"

	"golang.org/x/term"

	"github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"

	"github.com/gatework/firemon/internal/cli"
)

func main() {
	os.Exit(ncli.RunAppProcess("firemon", cli.StartupCommands, bindStartupSchema, func(ctx context.Context) int {
		env := bootstrap.Environ(os.Environ())
		return cli.Run(ctx, os.Args[1:], cli.Deps{
			Program: os.Args[0], Interactive: term.IsTerminal(int(os.Stdin.Fd())),
			Environ: env, Getenv: func(name string) string { return env[name] },
			Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Now: time.Now,
		})
	}))
}

func bindStartupSchema(cmd *cobra.Command) {
	path := strings.TrimPrefix(strings.ReplaceAll(cmd.CommandPath(), " ", "."), "firemon.")
	ncli.SetResultSchema(cmd, cli.ResultSchema(path))
}
