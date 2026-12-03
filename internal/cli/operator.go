package cli

import (
	"context"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/bootstrap"
)

// OperatorCommands returns a fresh command tree for operation discovery.
func OperatorCommands() *cobra.Command { return (&options{deps: &Deps{}}).root(context.Background()) }

// RunOperation executes a validated linked invocation with caller-owned output.
func RunOperation(ctx context.Context, args []string, out, errOut io.Writer) int {
	return Run(ctx, args, Deps{Stdin: strings.NewReader(""), Stdout: out, Stderr: errOut, Environ: nboot.Environ(os.Environ()), Getenv: os.Getenv, Now: time.Now})
}
