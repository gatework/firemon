// Command firemon queries, designs and deploys firewall policy for
// Hillstone and PAN-OS devices.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"golang.org/x/term"

	"github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"

	"github.com/gatework/firemon/internal/cli"
)

func main() {
	// Consume the level once at process startup. NetOps v1.3 reads it
	// before calling the command, which would both duplicate completion
	// logs and bypass the JSON error envelope for a bad setting.
	env := bootstrap.Environ(os.Environ())
	if env["GATEWORK_LOG_LEVEL"] != "" {
		if err := os.Unsetenv("GATEWORK_LOG_LEVEL"); err != nil {
			fmt.Fprintln(os.Stderr, "firemon: 无法初始化日志环境")
			os.Exit(cli.ExitError)
		}
	}
	os.Exit(ncli.RunProcess(func(ctx context.Context) int {
		return cli.Run(ctx, os.Args[1:], cli.Deps{
			Program: os.Args[0], Interactive: term.IsTerminal(int(os.Stdin.Fd())),
			Environ: env, Getenv: func(name string) string { return env[name] },
			Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Now: time.Now,
		})
	}))
}
