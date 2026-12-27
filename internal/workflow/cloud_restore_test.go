package workflow

import (
	"errors"
	"testing"

	"github.com/gatework/netops/v2/store"

	"github.com/gatework/firemon/adapter/aliyun"
	v "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

func interruptedRollback(t *testing.T) (string, *simulatedCloud, CloudOrder, CloudOrder, CloudResult) {
	t.Helper()
	ctx := t.Context()
	root, api, p := cloudScenario(t)
	intent := p.Intent
	intent.Service = "tcp/80,tcp/443"
	script, err := v.Design(p.Baseline, intent)
	if err != nil {
		t.Fatal(err)
	}
	p, err = SealCloud(ctx, root, p.Baseline, intent, script)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RunCloud(ctx, root, p.Digest, "apply", p.Digest, api); err != nil {
		t.Fatal(err)
	}
	undo, err := PlanCloudRollback(ctx, root, p.Digest)
	if err != nil {
		t.Fatal(err)
	}
	api.refuseStep = 4
	r, err := RunCloud(ctx, root, undo.Digest, "rollback", undo.Digest, api)
	if !errors.Is(err, aliyun.ErrNotSent) || r.Status != "partial" || len(r.Steps) != 1 || r.NotSent == nil || api.writes != 3 {
		t.Fatalf("expected rollback refusal after one operation: %+v %v", r, err)
	}
	return root, api, p, undo, r
}

func TestCloudVerifyManualRestoration(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root, api, p, undo, write := interruptedRollback(t)
	if _, err := RunCloud(ctx, root, write.ID, "verify", "", api); err == nil {
		t.Fatal("partial configuration released the write barrier")
	}
	api.live = p.Baseline
	r, err := RunCloud(ctx, root, write.ID, "verify", "", api)
	if err != nil || r.Status != "rolled_back" || r.ControlPlane != "confirmed" || r.DataPlane != "pending" ||
		len(r.Steps) != 1 || r.NotSent == nil || *r.NotSent != *write.NotSent || !r.ConfirmedAt.IsZero() || api.writes != 3 {
		t.Fatalf("restoration did not preserve the partial execution: %+v %v", r, err)
	}
	if latest, err := LoadCloudSnapshot(ctx, root, p.Baseline.Target); err != nil || len(latest.Rules) != 0 {
		t.Fatalf("original baseline not republished: %v", err)
	}
	for _, order := range []CloudOrder{p, undo} {
		if h, err := CloudHistory(ctx, root, order.Digest, ""); err != nil || h.Status != "rolled_back" {
			t.Errorf("incorrect history: %s %v", h.Status, err)
		}
		if _, err := RunCloud(ctx, root, order.Digest, cloudAction(order), order.Digest, api); err == nil || api.writes != 3 {
			t.Fatal("replayed a restored approval")
		}
	}
	if _, err := PlanCloudRollback(ctx, root, p.Digest); err == nil {
		t.Fatal("issued a duplicate rollback")
	}
}

func TestCloudManualRestorationRequiresProof(t *testing.T) {
	t.Parallel()
	for _, tc := range []string{"dispatch", "prefix", "not_sent", "extra_readback", "running", "missing_ack", "chain", "scope", "protection"} {
		t.Run(tc, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			root, api, p, undo, write := interruptedRollback(t)
			api.live = p.Baseline
			files, err := store.OpenExisting(root)
			if err != nil {
				t.Fatal(err)
			}
			switch tc {
			case "dispatch":
				err = files.Remove("cloud/plans/" + undo.Digest + "/dispatch.json")
			case "prefix":
				err = files.Remove("cloud/plans/" + undo.Digest + "/readback-1.json")
			case "extra_readback":
				_, err = files.WriteJSON(ctx, "cloud/plans/"+undo.Digest+"/readback-2.json", "unexpected")
			case "running":
				write.Status = "running"
				_, err = files.WriteJSON(ctx, cloudAttemptPath(write.ID), write)
			case "missing_ack":
				write.Steps[0].RequestID = ""
				_, err = files.WriteJSON(ctx, cloudAttemptPath(write.ID), write)
			case "not_sent":
				write.NotSent.UUID = "different"
				_, err = files.WriteJSON(ctx, cloudAttemptPath(write.ID), write)
			case "chain":
				err = files.Remove(reversePath(p.Digest))
			case "scope":
				api.live.Complete = false
			case "protection":
				api.live.Protected = false
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := RunCloud(ctx, root, write.ID, "verify", "", api); err == nil || api.writes != 3 {
				t.Fatal("released or replayed without proof")
			}
			if pending, err := readCloudPending(ctx, files, cloudPendingPath(p.Baseline.Target.AccountID)); err != nil || pending != undo.Digest {
				t.Fatalf("lost pending approval: %q %v", pending, err)
			}
		})
	}
}
