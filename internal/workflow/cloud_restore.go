package workflow

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	v "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

// A partially dispatched rollback must never be continued automatically.
// A fresh observation can establish manual restoration only when the first
// unsent step was explicitly refused and the preceding writes were confirmed.
func (r *cloudRun) verifyRestoration(ctx context.Context, pending string) error {
	if pending != r.order.Digest {
		return errors.New("cloud rollback: restoration requires the pending rollback")
	}
	if _, err := VerifyCloudOrder(ctx, r.files.Root(), r.order); err != nil {
		return err
	}
	baseline, err := r.restorationBaseline(ctx)
	if err != nil {
		return err
	}
	prefix, err := r.readConfirmed(ctx)
	if err != nil {
		return err
	}
	if err := r.matchesPrefix(prefix); err != nil {
		return err
	}
	start := time.Now().UTC()
	live, err := r.api.Collect(ctx, baseline.Target)
	if err != nil {
		return err
	}
	if live.ObservedAt.Before(start) || live.ObservedAt.After(time.Now().UTC()) {
		return errors.New("cloud rollback: observation outside verification interval")
	}
	if err := checkRestoredState(baseline, prefix, live); err != nil {
		return err
	}
	if err := r.advanceRevision(ctx, live.ObservedAt, false); err != nil {
		return err
	}
	path, err := storeCloudSnapshot(ctx, r.files, live, false)
	if err != nil {
		return err
	}
	// Preserve the script's actual prefix, refusal and unset completion time.
	r.result.Snapshot, r.result.Status, r.result.ControlPlane = path, "rolled_back", "confirmed"
	if err := r.persist(ctx); err != nil {
		return err
	}
	return r.clearPending(ctx)
}

func checkRestoredState(baseline, prefix, live v.Snapshot) error {
	if !live.ObservedAt.After(prefix.ObservedAt) {
		return errors.New("cloud rollback: restoration needs a fresh observation")
	}
	if err := requireCloudMatch(baseline, live, nil); err != nil {
		return fmt.Errorf("cloud rollback: restore the complete original baseline before verification: %w", err)
	}
	return nil
}

// Keep the prefix proof independent of the later restoration observation.
// An offline reader must be able to validate both without opening a client.
func (r *cloudRun) checkRestoration(ctx context.Context, prefix v.Snapshot) error {
	baseline, err := r.restorationBaseline(ctx)
	if err != nil {
		return err
	}
	id := strings.TrimSuffix(filepath.Base(r.result.Snapshot), ".json")
	live, err := LoadFixedCloudSnapshot(ctx, r.files.Root(), baseline.Target, id)
	if err != nil {
		return err
	}
	return checkRestoredState(baseline, prefix, live)
}

func (r *cloudRun) restorationBaseline(ctx context.Context) (v.Snapshot, error) {
	var empty v.Snapshot
	if err := r.checkRefusal(ctx); err != nil {
		return empty, err
	}
	var undo string
	if err := r.files.ReadJSON(ctx, reversePath(r.order.Original), 4096, &undo); err != nil {
		return empty, err
	}
	if undo != r.order.Digest {
		return empty, errors.New("cloud rollback: different active rollback")
	}
	original, err := readCloudOrder(ctx, r.files.Root(), r.order.Original)
	if err != nil {
		return empty, err
	}
	if original.Original != "" || original.Baseline.Target != r.order.Baseline.Target {
		return empty, errors.New("cloud rollback: original target mismatch")
	}
	if _, err := VerifyCloudOrder(ctx, r.files.Root(), original); err != nil {
		return empty, err
	}
	return original.Baseline, nil
}

func (r *cloudRun) checkRefusal(ctx context.Context) error {
	res := r.result
	n := len(res.Steps)
	if r.order.Original == "" || res.NotSent == nil || n == 0 || n >= len(r.script.Operations) ||
		res.StartedAt.IsZero() || !res.ConfirmedAt.IsZero() || res.DataPlane != "pending" || res.Log != nil ||
		res.PriorPending != "" && res.PriorPending != r.order.Original {
		return errors.New("cloud rollback: invalid partial rollback")
	}
	op, err := bindCloudOperation(r.script.Operations[n], r.bindings())
	if err != nil {
		return err
	}
	want := CloudStep{Index: n + 1, Kind: op.Kind, Verb: op.Verb, Ref: op.Ref, UUID: op.UUID, State: "not_sent"}
	if *res.NotSent != want || slices.ContainsFunc(res.Steps, func(s CloudStep) bool { return s.State != "confirmed" || s.RequestID == "" }) {
		return errors.New("cloud rollback: unproved dispatch boundary")
	}
	names, err := r.files.List("cloud/plans/" + r.order.Digest)
	if err != nil {
		return err
	}
	if slices.Contains(names, fmt.Sprintf("readback-%d.json", n+1)) {
		return errors.New("cloud rollback: conflicting readback for unsent operation")
	}
	var id string
	if err := r.files.ReadJSON(ctx, "cloud/plans/"+r.order.Digest+"/dispatch.json", 4096, &id); err != nil {
		return err
	}
	write, found, err := readCloudAttempt(ctx, r.files.Root(), id)
	if err != nil {
		return err
	}
	if !found || id != res.ID || write.Origin != id || write.Digest != res.Digest || write.Operation != "apply" || write.Action != "rollback" || write.Previous ||
		write.Status != "partial" || write.ControlPlane != "confirmed" || write.DataPlane != "pending" || write.Log != nil ||
		!write.ConfirmedAt.IsZero() || !write.StartedAt.Equal(res.StartedAt) ||
		write.PriorPending != res.PriorPending || write.NotSent == nil || *write.NotSent != want || !slices.Equal(write.Steps, res.Steps) {
		return errors.New("cloud rollback: missing or conflicting dispatch evidence")
	}
	return nil
}
