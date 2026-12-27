package deploy_test

import (
	"context"
	"errors"
	"testing"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/firemon/deploy"
)

type scopedApproval struct{ deploy.Review }

func (s scopedApproval) ScopeDigest() evidence.Digest {
	return evidence.DigestString("independent verified scope")
}

func TestDeploymentRequiresSeparateScopeConfirmation(t *testing.T) {
	t.Parallel()
	p, commands := planFor(t, fixture(t))
	req := approved(t, p, labDevice, fixed(commands))
	ordinary := req.Review
	req.Review = scopedApproval{ordinary}
	opened := false
	stop := errors.New("test transport stopped before login")
	d := deploy.New(func(context.Context, func(context.Context, deploy.Session) error) (error, error) {
		opened = true
		return stop, nil
	}, deploy.Options{Writer: fixed(commands), Guard: testGuard(t), Journal: newJournal(t)})
	for _, scope := range []evidence.Digest{"", req.Confirm, evidence.DigestString("another segment")} {
		req.ConfirmScope = scope
		if _, err := d.Deploy(t.Context(), req); !errors.Is(err, deploy.ErrReviewMismatch) || opened {
			t.Fatalf("scope %q reached transport: %v", scope, err)
		}
	}
	req.ConfirmScope = req.Review.ScopeDigest()
	if _, err := d.Deploy(t.Context(), req); !opened || !errors.Is(err, stop) {
		t.Fatalf("confirmed scope did not reach transport: %v", err)
	}
	req.Review = ordinary
	if _, err := d.Deploy(t.Context(), req); !errors.Is(err, deploy.ErrReviewMismatch) {
		t.Fatalf("ordinary approval accepted scope: %v", err)
	}
}
