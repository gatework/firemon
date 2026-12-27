package workflow

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/planfile"
)

// ShowAttempt checks recovered command progress against the original approval.
func ShowAttempt(ctx context.Context, root, id string) (deploy.Attempt, error) {
	h, err := filestore.OpenReceiptHistory(root)
	if err != nil {
		return deploy.Attempt{}, err
	}
	r, err := h.Attempt(ctx, id)
	if err != nil || r.Previous || !r.Record.Identity.PlanDigest.Valid() {
		return r, err
	}
	p, err := filestore.InspectPlan(ctx, root, r.Plan)
	if err != nil {
		return r, err
	}
	if !deploy.MatchesRecord(p.Document, r.Record) {
		return r, deploy.ErrReviewMismatch
	}
	return r, nil
}

// Connection resolves credentials and guards only after the attempt is bound.
type Connection func(bootstrap.Platform) (deploy.Opener, deploy.Guard, *deploy.Publication, error)

// RunChange supplies the stored approval and lazy CLI connection to the SDK.
func RunChange(ctx context.Context, journals filestore.Journals, p *filestore.StoredPlan, source string, confirm evidence.Digest, confirmScope string, connect Connection, now func() time.Time) (result deploy.Attempt, err error) {
	if p == nil || p.Document == nil || connect == nil {
		return deploy.Attempt{}, deploy.ErrReviewMismatch
	}
	h, err := journals.OpenExecutions()
	if err != nil {
		return deploy.Attempt{}, err
	}
	defer func() { err = errors.Join(err, h.Close()) }()
	d := deploy.NewDeferred(h, now, func(ctx context.Context, at time.Time) (deploy.Preparation, error) {
		return prepareChange(ctx, journals, p, source != "", at, connect)
	})
	req := deploy.Request{Device: p.Target, Review: p.Document, Confirm: confirm, ConfirmScope: evidence.Digest(confirmScope)}
	if source != "" {
		return d.Verify(ctx, req, source)
	}
	return d.Deploy(ctx, req)
}

func prepareChange(ctx context.Context, journals filestore.Journals, p *filestore.StoredPlan, verify bool, at time.Time, connect Connection) (deploy.Preparation, error) {
	if verify && p.Baseline == nil {
		return deploy.Preparation{}, fmt.Errorf("%w: verification requires the original model; import its matching snapshot with change --plan --plan-file", planfile.ErrReview)
	}
	loc, err := time.LoadLocation(p.TimeZone)
	if err != nil {
		return deploy.Preparation{}, err
	}
	platform, err := bootstrap.Lookup(p.Document.Vendor(), loc, p.ServiceOverrides)
	if err != nil {
		return deploy.Preparation{}, err
	}
	open, guard, refresh, err := connect(platform)
	if err != nil {
		return deploy.Preparation{}, err
	}
	var version string
	if p.Baseline == nil {
		p, version, err = loadPortable(ctx, journals, p, open, guard)
		if err != nil {
			return deploy.Preparation{}, err
		}
	}
	plan, _, err := p.Document.ReplayContext(ctx, p.Baseline, platform, at)
	if err != nil {
		return deploy.Preparation{}, err
	}
	writer := deploy.WriterFunc(func(plan *design.Plan) (change.Script, error) {
		s, err := platform.Render(plan)
		return platform.DeploymentScript(s), err
	})
	return deploy.Preparation{
		Plan: plan, Open: open, Guard: guard, Publication: refresh, Writer: writer,
		Unversioned: p.Document.DeploymentProfile().OptionalVersion && p.Baseline.Version() == "", LiveVersion: version,
	}, nil
}

func loadPortable(ctx context.Context, journals filestore.Journals, p *filestore.StoredPlan, open deploy.Opener, guard deploy.Guard) (*filestore.StoredPlan, string, error) {
	cfg, version, err := deploy.ReadBaseline(ctx, open, guard, p.Target, p.Document)
	if err != nil {
		return nil, "", fmt.Errorf("the portable approval needs its original baseline: %w", err)
	}
	if err := journals.StorePlan(ctx, p.Document, p.Binding, cfg); err != nil {
		return nil, "", err
	}
	bound, err := filestore.LoadPlan(ctx, journals.Root(), string(p.Document.Digest()))
	return bound, version, err
}
