package cli

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/term"
)

// Bind a single operation before loading settings. Values from command
// arguments and error messages never become log attributes.
func (o *options) bindOperation(cmd *cobra.Command) error {
	if o.deps.Logger == nil && o.deps.layout().Managed() {
		o.deps.Logger = ncli.OperationLogger(cmd.Context())
	}
	if level := o.deps.Environ["GATEWORK_LOG_LEVEL"]; o.deps.Logger == nil && level != "" && level != "off" {
		logger, err := bootstrap.OperationLogger(o.deps.Stderr, level)
		if err != nil {
			return &usageError{ncli.WithIssue(errors.New("GATEWORK_LOG_LEVEL 仅支持 off、debug、info、warn、error"), "GATEWORK_LOG_LEVEL", "invalid_value")}
		}
		o.deps.Logger = logger
	}
	if o.deps.Logger == nil {
		return nil
	}
	op := strings.ReplaceAll(cmd.CommandPath(), " ", ".")
	if action := changeAction(cmd); action != "" {
		op += "." + action
	}
	o.deps.Logger = o.deps.Logger.With(slog.String("module", "firemon"), slog.String("operation_id", rand.Text()), slog.String("operation", op))
	return nil
}

func logOutcome(ctx context.Context, logger *slog.Logger, started time.Time, exit int) {
	level := slog.LevelInfo
	switch exit {
	case ExitUsage, ExitUndecided, term.ExitInterrupted:
		level = slog.LevelWarn
	case ExitError:
		level = slog.LevelError
	}
	logger.LogAttrs(ctx, level, "firemon outcome", slog.String("stage", "complete"),
		slog.String("status", term.OutcomeStatus(exit)), slog.Int("exit_code", exit),
		slog.Int64("duration_ms", time.Since(started).Milliseconds()))
}

// stage records timings only. The boundary that handles a failure owns
// its diagnostic and the durable journal remains the source of write evidence.
func (o *options) stage(ctx context.Context, name string, started time.Time, err error, attrs ...slog.Attr) {
	if o.deps == nil || o.deps.Logger == nil || !o.deps.Logger.Enabled(ctx, slog.LevelDebug) {
		return
	}
	status := "ok"
	switch {
	case err == nil:
	case errors.Is(err, errFindings):
		status = term.OutcomeStatus(ExitFindings)
	case errors.Is(err, errUndecided):
		status = term.OutcomeStatus(ExitUndecided)
	default:
		status = "failed"
		code := failure.Primary(err)
		if issue, ok := term.IssueOf(err); ok {
			code = failure.Code(issue.Code)
		}
		attrs = append(attrs, slog.String("failure_code", string(code)))
	}
	if o.profile != nil {
		attrs = append(attrs, slog.String("environment", o.profile.Name))
	}
	attrs = append(attrs, slog.String("stage", name), slog.String("status", status), slog.Int64("duration_ms", time.Since(started).Milliseconds()))
	o.deps.Logger.LogAttrs(ctx, slog.LevelDebug, "firemon stage", attrs...)
}
