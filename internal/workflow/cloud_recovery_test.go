package workflow

import (
	"errors"
	"testing"

	"github.com/gatework/netops/v2/store"

	"github.com/gatework/firemon/adapter/aliyun"
	v "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

func partialCloudChange(t *testing.T) (string, *simulatedCloud, CloudOrder, CloudOrder) {
	t.Helper()
	root, api, p := cloudScenario(t)
	intent := p.Intent
	intent.Service = "tcp/80,tcp/443"
	script, err := v.Design(p.Baseline, intent)
	if err != nil {
		t.Fatal(err)
	}
	p, err = SealCloud(t.Context(), root, p.Baseline, intent, script)
	if err != nil {
		t.Fatal(err)
	}
	api.refuseStep = 2
	r, err := RunCloud(t.Context(), root, p.Digest, "apply", p.Digest, api)
	if !errors.Is(err, aliyun.ErrNotSent) || r.Status != "partial" || api.writes != 1 {
		t.Fatalf("partial change: %+v %v", r, err)
	}
	undo, err := PlanCloudRollback(t.Context(), root, p.Digest)
	if err != nil {
		t.Fatal(err)
	}
	return root, api, p, undo
}

func TestCloudRollbackBeforeDispatch(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		crash bool
	}{
		{"provider refused", false},
		{"interrupted after acquiring marker", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root, api, p, undo := partialCloudChange(t)
			ctx := t.Context()
			first, err := RunCloud(ctx, root, undo.Digest, "rollback", undo.Digest, api)
			if !errors.Is(err, aliyun.ErrNotSent) || len(first.Steps) != 0 || api.writes != 1 {
				t.Fatalf("expected refusal before dispatch: %+v %v", first, err)
			}
			if tc.crash {
				interruptCloudRollback(t, root, undo)
				if _, err := PlanCloudRollback(ctx, root, p.Digest); err == nil {
					t.Fatal("replaced an unresolved rollback")
				}
				if _, err := ReviewCloud(ctx, root, undo.Digest, ""); err != nil {
					t.Fatalf("CLI cannot open the interrupted approval for verification: %v", err)
				}
				if _, err := RunCloud(ctx, root, first.ID, "verify", "", api); err == nil {
					t.Fatal("verified a write that never took place")
				}
			}
			if _, err := LoadCloudSnapshot(ctx, root, p.Baseline.Target); err == nil {
				t.Fatal("a zero-dispatch rollback released the original pending change")
			}
			files, err := store.OpenExisting(root)
			if err != nil {
				t.Fatal(err)
			}
			owner, err := readCloudPending(ctx, files, cloudPendingPath(p.Baseline.Target.AccountID))
			if err != nil || owner != p.Digest {
				t.Fatalf("pending owner %q, want original %q: %v", owner, p.Digest, err)
			}
			original, err := CloudHistory(ctx, root, p.Digest, "")
			if err != nil || original.Status != "partial" || original.ReversedBy != "" {
				t.Fatalf("lost confirmed original prefix: %+v %v", original, err)
			}
			next, err := PlanCloudRollback(ctx, root, p.Digest)
			if err != nil || next.Digest == undo.Digest || next.Forward != undo.Forward {
				t.Fatalf("expected a fresh approval of the same inverse: %v", err)
			}
			api.refuseStep = 0
			if _, err := RunCloud(ctx, root, undo.Digest, "rollback", undo.Digest, api); err == nil || api.writes != 1 {
				t.Fatal("replayed a superseded approval")
			}
			if _, err := RunCloud(ctx, root, next.Digest, "rollback", next.Digest, api); err != nil || api.writes != 2 {
				t.Fatalf("new rollback approval: %v", err)
			}
			if _, err := RunCloud(ctx, root, first.ID, "verify", "", api); err == nil || api.writes != 2 {
				t.Fatal("superseded rollback was accepted")
			}
			if _, err := PlanCloudRollback(ctx, root, p.Digest); err == nil {
				t.Fatal("issued another inverse for a completed rollback")
			}
			if _, err := VerifyCloudOrder(ctx, root, next); err != nil {
				t.Fatalf("lost reviewed rollback receipt: %v", err)
			}
			if latest, err := LoadCloudSnapshot(ctx, root, p.Baseline.Target); err != nil || len(latest.Rules) != 0 {
				t.Fatalf("rollback did not restore latest: %+v %v", latest, err)
			}
		})
	}
}

func interruptCloudRollback(t *testing.T, root string, undo CloudOrder) {
	t.Helper()
	ctx := t.Context()
	files, err := store.OpenExisting(root)
	if err != nil {
		t.Fatal(err)
	}
	r, err := CloudHistory(ctx, root, undo.Digest, "rollback")
	if err != nil {
		t.Fatal(err)
	}
	r.Status, r.NotSent = "pending", nil
	if _, err := files.WriteJSON(ctx, cloudResultPath(undo.Digest), r); err != nil {
		t.Fatal(err)
	}
	r.Operation, r.Origin = "apply", r.ID
	if _, err := files.WriteJSON(ctx, cloudAttemptPath(r.ID), r); err != nil {
		t.Fatal(err)
	}
	if _, err := files.WriteJSON(ctx, cloudPendingPath(undo.Baseline.Target.AccountID), undo.Digest); err != nil {
		t.Fatal(err)
	}
}

func TestCloudSnapshotRefusesUnverifiedReadback(t *testing.T) {
	t.Parallel()
	root, api, p := cloudScenario(t)
	ctx := t.Context()
	r, err := RunCloud(ctx, root, p.Digest, "apply", p.Digest, api)
	if err != nil {
		t.Fatal(err)
	}
	api.live = p.Baseline
	if _, err := RunCloud(ctx, root, r.ID, "verify", "", api); err == nil {
		t.Fatal("verified drifted configuration")
	}
	if _, err := LoadCloudSnapshot(ctx, root, p.Baseline.Target); err == nil {
		t.Fatal("exposed an unverified readback as a trusted latest observation")
	}
	refs, err := CloudSnapshots(ctx, root, p.Baseline.Target)
	if err != nil || len(refs) == 0 || !refs[0].Unverified {
		t.Fatalf("missing failed proof: %+v %v", refs, err)
	}
	fixed, err := LoadFixedCloudSnapshot(ctx, root, p.Baseline.Target, refs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := StoreCloudSnapshot(ctx, root, fixed); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCloudSnapshot(ctx, root, p.Baseline.Target); err == nil {
		t.Fatal("reimport promoted unverified evidence")
	}
}

func TestCloudRollbackWithoutPriorOwner(t *testing.T) {
	t.Parallel()
	root, api, p := cloudScenario(t)
	ctx := t.Context()
	if _, err := RunCloud(ctx, root, p.Digest, "apply", p.Digest, api); err != nil {
		t.Fatal(err)
	}
	undo, err := PlanCloudRollback(ctx, root, p.Digest)
	if err != nil {
		t.Fatal(err)
	}
	api.refuseStep = 2
	if _, err := RunCloud(ctx, root, undo.Digest, "rollback", undo.Digest, api); !errors.Is(err, aliyun.ErrNotSent) {
		t.Fatal(err)
	}
	if s, err := LoadCloudSnapshot(ctx, root, p.Baseline.Target); err != nil || len(s.Rules) != 1 {
		t.Fatalf("blocked confirmed forward change: %+v %v", s, err)
	}
}

func TestCloudReplacementRequiresLatestRefusal(t *testing.T) {
	t.Parallel()
	root, api, p, undo := partialCloudChange(t)
	ctx := t.Context()
	var previous CloudOrder
	for range 2 {
		if _, err := RunCloud(ctx, root, undo.Digest, "rollback", undo.Digest, api); !errors.Is(err, aliyun.ErrNotSent) {
			t.Fatal(err)
		}
		next, err := PlanCloudRollback(ctx, root, p.Digest)
		if err != nil || next.PreviousRollback != undo.Digest || next.Digest == undo.Digest {
			t.Fatalf("replacement lost predecessor: %+v %v", next, err)
		}
		if previous.Digest != "" {
			if _, err := VerifyCloudOrder(ctx, root, previous); err == nil {
				t.Fatal("a superseded rollback still passed review")
			}
		}
		previous, undo = undo, next
	}
	api.refuseStep = 0
	api.live = p.Baseline
	if _, err := RunCloud(ctx, root, undo.Digest, "rollback", undo.Digest, api); err == nil || api.writes != 1 {
		t.Fatal("replaced a rollback on a drifted prefix")
	}
}
