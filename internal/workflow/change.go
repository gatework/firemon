package workflow

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/gatework/netops/change"
	"github.com/gatework/netops/device"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/bootstrap"
)

// Proposal is a designed and rendered change.
type Proposal struct {
	Plan   *design.Plan
	Script design.Script
	// Review identifies the artifact and target when submitting an offline proposal.
	Review deploy.Review
}

// Propose designs and renders the change that permits intent.
func Propose(ctx context.Context, fw *firemon.Firewall, p bootstrap.Platform, intent design.Intent, now func() time.Time) (Proposal, error) {
	plan, err := design.New(fw, design.Options{Now: now, Naming: p.Naming, Capabilities: p.Capabilities}).PlanContext(ctx, intent)
	if err != nil {
		return Proposal{}, err
	}
	if !plan.Ready() {
		return Proposal{Plan: plan}, nil
	}
	script, err := p.Render(plan)
	if err != nil {
		return Proposal{}, err
	}
	return Proposal{Plan: plan, Script: script}, nil
}

// Target is a device that lends deployment sessions and persists changes.
type Target interface {
	Open(ctx context.Context, run func(context.Context, deploy.Session) error) (opErr, closeErr error)
	Device() device.Device
}

// Apply deploys a proposal, then persists it once the readback verified.
func Apply(ctx context.Context, t Target, p bootstrap.Platform, prop Proposal, journal deploy.Executions, guard deploy.Guard, refresh deploy.Refresh, now func() time.Time) (deploy.Receipt, error) {
	write := deploy.WriterFunc(func(plan *design.Plan) (change.Script, error) {
		script, err := p.Render(plan)
		if err != nil {
			return change.Script{}, err
		}
		if !slices.Equal(script.Commands, prop.Script.Commands) || !slices.Equal(script.Rollback, prop.Script.Rollback) {
			return change.Script{}, errors.New("workflow: rendered script differs from reviewed proposal")
		}
		return p.DeploymentScript(script), nil
	})
	d := deploy.New(t.Open, deploy.Options{Writer: write, Journal: journal, Now: now, Guard: guard})
	return d.Deploy(ctx, deploy.Request{Plan: prop.Plan, Device: t.Device(), Review: prop.Review, Refresh: refresh})
}
