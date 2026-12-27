package cli

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/adapter/yamlfile"
	nboot "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/cli/settings"
	"github.com/gatework/netops/v2/store/snapshot"
)

// OperatorCommands returns a fresh command tree for operation discovery.
func OperatorCommands() *cobra.Command { return (&options{deps: &Deps{}}).root(context.Background()) }

// RunOperation executes an unscoped linked invocation with caller-owned output.
func RunOperation(ctx context.Context, args []string, out, errOut io.Writer) int {
	return RunOperatorEnvironment(ctx, "", args, out, errOut)
}

// RunOperatorEnvironment pins a linked operation to the serving environment.
func RunOperatorEnvironment(ctx context.Context, environment string, args []string, out, errOut io.Writer) int {
	environ := nboot.Environ(os.Environ())
	if environ["GATEWORK_HOME"] != "" {
		if name := ncli.InvocationEnvironment(OperatorCommands, args, environment); name != "" {
			environ["GATEWORK_ENVIRONMENT"] = name
		}
	}
	return Run(ctx, args, Deps{
		operatorEnvironment: environment, Stdin: strings.NewReader(""), Stdout: out, Stderr: errOut,
		Environ: environ, Getenv: func(key string) string { return environ[key] }, Now: time.Now,
	})
}

// Pin the environment even if a settings file changes after server startup.
// An environment-specific topology or snapshot applies only to its own scope.
func (o *options) operatorSettings(s yamlfile.Settings) yamlfile.Settings {
	if o.deps.operatorEnvironment == "" {
		return s
	}
	o.read.Environment = o.deps.operatorEnvironment
	if s.Environment != "" && s.Environment != o.read.Environment {
		return yamlfile.Settings{}
	}
	s.Environment = ""
	return s
}

func (o *options) readEnvironment(ctx context.Context, layout nboot.Env, configured string) (*nboot.Environment, error) {
	profile, err := layout.ReadEnvironment(ctx, o.read.Environment, configured)
	if o.deps.operatorEnvironment == "default" && errors.Is(err, fs.ErrNotExist) {
		return nil, nil //nolint:nilnil // An unconfigured default is the supported standalone mode.
	}
	return profile, err
}

func (o *options) showOperatorSettings(cmd *cobra.Command, _ []string) error {
	layout := o.deps.layout()
	doc, err := layout.ReadSettings(cmd.Context(), o.settings, o.noSettings)
	if err != nil {
		return err
	}
	if _, err = yamlfile.ParseSettings(doc.Body); err != nil {
		return err
	}
	o.read.Environment = o.deps.operatorEnvironment
	profile, err := o.readEnvironment(cmd.Context(), layout, "")
	if err != nil {
		return err
	}
	return ncli.WriteCommandResult(cmd, settings.DescribeResolved(layout, doc, profile, ""), nil)
}

// A shared snapshot store also holds sets for other tools. A physical Firemon
// snapshot must belong to the bound environment and contain only firewalls.
func firewallSnapshot(s *snapshot.Set, environment string) bool {
	return s.Manifest.Environment == environment && len(s.Manifest.Members) > 0 &&
		!slices.ContainsFunc(s.Manifest.Members, func(m snapshot.Member) bool {
			_, ok := netconnector.FirewallVendor(m.Device.Platform)
			return !ok
		})
}

func (o *options) physicalSnapshotView(cmd *cobra.Command, args []string, show func(*cobra.Command, []string) error) error {
	scope, err := o.cacheScope(cmd)
	if err != nil {
		return err
	}
	ctx, dir := cmd.Context(), scope.Profile.Storage().Snapshots
	if cmd.Name() == "show" {
		set, err := snapshot.OpenSetAt(ctx, dir, args[0])
		if errors.Is(err, fs.ErrNotExist) {
			return ncli.ErrNoData
		}
		if err != nil {
			return err
		}
		if !firewallSnapshot(set, o.deps.operatorEnvironment) {
			return ncli.ErrNoData
		}
		return show(cmd, args)
	}
	ids, err := snapshot.SetIDsAt(dir)
	if err != nil {
		return err
	}
	visible := []string{}
	for _, id := range ids {
		set, err := snapshot.OpenSetAt(ctx, dir, id)
		if err != nil {
			return err
		}
		if firewallSnapshot(set, o.deps.operatorEnvironment) {
			visible = append(visible, id)
		}
	}
	return ncli.WriteCommandResult(cmd, visible, nil)
}
