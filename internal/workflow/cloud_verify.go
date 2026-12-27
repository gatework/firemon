package workflow

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/store"

	"github.com/gatework/firemon/adapter/aliyun"
	"github.com/gatework/firemon/traffic"
	v "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

func (r *cloudRun) verify(ctx context.Context) error {
	pending, err := readCloudPending(ctx, r.files, r.marker)
	if err != nil {
		return err
	}
	ownsOriginal := len(r.result.Steps) == 0 && pending == r.order.Original
	if pending != "" && pending != r.order.Digest && !ownsOriginal {
		return errors.New("cloud change: another approval requires verification")
	}
	if len(r.result.Steps) == 0 {
		return r.verifyNoDispatch(ctx)
	}
	if r.order.Original != "" && r.result.NotSent != nil {
		return r.verifyRestoration(ctx, pending)
	}
	if err := r.observe(ctx); err != nil {
		return err
	}
	if r.result.Status == "partial" {
		return fmt.Errorf("cloud change: only %d of %d operations were confirmed; review rollback", len(r.result.Steps), len(r.script.Operations))
	}
	if err := r.clearPending(ctx); err != nil {
		return err
	}
	return r.verifyTraffic(ctx)
}

// A crash can leave a zero-step receipt before its reverse link or account
// marker was written. Only repair the exact predecessor reviewed in the order.
func (r *cloudRun) verifyNoDispatch(ctx context.Context) error {
	if r.order.Original != "" {
		undo, err := linkedCloudRollback(ctx, r.files, r.order.Original)
		if err != nil {
			return err
		}
		if undo.Digest != r.order.Digest {
			if undo.Digest != r.order.PreviousRollback {
				return errors.New("cloud change: superseded rollback")
			}
			if _, err := VerifyCloudOrder(ctx, r.files.Root(), r.order); err != nil {
				return err
			}
			if _, err := r.files.WriteJSON(ctx, reversePath(r.order.Original), r.order.Digest); err != nil {
				return err
			}
		}
	}
	if _, err := r.collectBaseline(ctx); err != nil {
		return err
	}
	r.result.Status = "not_sent"
	if err := r.persist(ctx); err != nil {
		return err
	}
	return errors.Join(errors.New("cloud change: no operation was dispatched"), r.clearPending(ctx))
}

func (r *cloudRun) clearPending(ctx context.Context) error {
	pending, err := readCloudPending(ctx, r.files, r.marker)
	if err != nil {
		return err
	}
	if pending != r.order.Digest {
		return nil
	}
	// A rollback borrows the marker from a partially applied forward order.
	// Restore it atomically if the rollback did not dispatch a single operation.
	if len(r.result.Steps) == 0 && r.order.Original != "" {
		if r.result.PriorPending != "" && r.result.PriorPending != r.order.Original {
			return errors.New("cloud change: inconsistent previous account owner")
		}
		original, err := CloudHistory(ctx, r.files.Root(), r.order.Original, "apply")
		if err != nil {
			return err
		}
		if original.ReversedBy != "" || original.ControlPlane != "confirmed" {
			return errors.New("cloud change: cannot establish original pending state")
		}
		if r.result.PriorPending != "" || original.Status == "partial" {
			_, err := r.files.WriteJSON(ctx, r.marker, r.order.Original)
			return err
		}
	}
	return r.files.Remove(r.marker)
}

func (r *cloudRun) observe(ctx context.Context) error {
	r.result.Snapshot = ""
	if _, err := r.collect(ctx, r.matchesPrefix); err != nil {
		if r.result.Snapshot == "" {
			return err
		}
		r.result.ControlPlane, r.result.DataPlane, r.result.Status = "pending", "pending", "pending"
		r.result.Log = nil
		return errors.Join(err, r.persist(ctx))
	}
	for i := range r.result.Steps {
		r.result.Steps[i].State = "confirmed"
	}
	r.result.ControlPlane, r.result.Status = "confirmed", "partial"
	if len(r.result.Steps) == len(r.script.Operations) {
		r.result.Status = "confirmed"
	}
	// Freeze the exact observation that may become a rollback baseline.
	// A later readback with different counters/timestamps must not invalidate
	// a previously reviewed rollback of this prefix.
	path := r.readbackPath()
	id := strings.TrimSuffix(filepath.Base(r.result.Snapshot), ".json")
	if _, err := r.files.Read(ctx, path, 4096); errors.Is(err, store.ErrNotFound) {
		if _, err := r.files.WriteJSON(ctx, path, id); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if r.result.Status == "confirmed" && r.result.ConfirmedAt.IsZero() {
		r.result.ConfirmedAt = time.Now().UTC()
	}
	return r.persist(ctx)
}

func (r *cloudRun) readbackPath() string {
	return fmt.Sprintf("cloud/plans/%s/readback-%d.json", r.order.Digest, len(r.result.Steps))
}

func (r *cloudRun) readConfirmed(ctx context.Context) (v.Snapshot, error) {
	var id string
	if err := r.files.ReadJSON(ctx, r.readbackPath(), 4096, &id); err != nil {
		return v.Snapshot{}, err
	}
	return LoadFixedCloudSnapshot(ctx, r.files.Root(), r.order.Baseline.Target, id)
}

func (r *cloudRun) matchesPrefix(live v.Snapshot) error {
	n := len(r.result.Steps)
	if n == 0 || n > len(r.script.Operations) {
		return errors.New("cloud receipt: invalid operation count")
	}
	prefix := r.script
	prefix.Operations = prefix.Operations[:n]
	bindings := map[string]string{}
	for i, step := range r.result.Steps {
		op := prefix.Operations[i]
		if step.Index != i+1 || step.Kind != op.Kind || step.Verb != op.Verb || step.Ref != op.Ref {
			return errors.New("cloud receipt: operation mismatch")
		}
		bound, err := bindCloudOperation(op, bindings)
		if err != nil {
			return err
		}
		if op.Verb == "create" {
			if step.State == "pending" || step.UUID == "" || step.RequestID == "" {
				return errors.New("cloud readback: missing acknowledged create UUID; cannot adopt a resource by content")
			}
			bindings[op.Ref] = step.UUID
		} else if bound.UUID != step.UUID {
			return errors.New("cloud receipt: operation UUID differs from approval")
		}
	}
	want, _, err := v.Simulate(r.order.Baseline, prefix)
	if err != nil {
		return err
	}
	return requireCloudMatch(want, live, bindings)
}

type cloudLogs interface {
	TrafficLogs(ctx context.Context, t v.Target, filter aliyun.LogFilter) ([]aliyun.Log, error)
}

func (r *cloudRun) verifyTraffic(ctx context.Context) error {
	logs, ok := r.api.(cloudLogs)
	if !ok {
		return nil
	}
	live, err := r.readConfirmed(ctx)
	if err != nil {
		return err
	}
	filter, action, ok := r.logFilter(ctx, live)
	if !ok {
		return nil
	}
	rows, err := logs.TrafficLogs(ctx, live.Target, filter)
	if err != nil {
		return err
	}
	for _, row := range rows {
		if !cloudLogMatches(row, filter, action, live.Target) {
			continue
		}
		r.result.Log, r.result.DataPlane = &row, "confirmed"
		return r.persist(ctx)
	}
	return nil
}

func cloudLogMatches(row aliyun.Log, filter aliyun.LogFilter, action string, target v.Target) bool {
	if row.RuleID != filter.RuleID || row.Action != action || row.RequestID == "" || row.Source != filter.Source || row.Destination != filter.Destination || !strings.EqualFold(row.Protocol, filter.Protocol) || row.Port != filter.Port {
		return false
	}
	if row.Start.Before(filter.Start) || row.Start.After(filter.End) || row.End.Before(row.Start) || row.End.After(filter.End) {
		return false
	}
	if target.Direction != "" && target.Direction != "both" && target.Direction != row.Direction {
		return false
	}
	return true
}

func (r *cloudRun) logFilter(ctx context.Context, live v.Snapshot) (aliyun.LogFilter, string, bool) {
	intent := r.order.Intent
	d, err := v.QueryContext(ctx, live, intent)
	if err != nil || d.Default || len(d.Matches) != 1 || (d.Verdict != "allowed" && d.Verdict != "denied") {
		return aliyun.LogFilter{}, "", false
	}
	f := aliyun.LogFilter{RuleID: d.Matches[0], Start: r.result.ConfirmedAt, End: time.Now().UTC()}
	for _, addr := range []struct {
		input string
		out   *string
	}{{intent.Source, &f.Source}, {intent.Destination, &f.Destination}} {
		as, err := traffic.ParseAddressSet(addr.input)
		ip, single := as.Single()
		if err != nil || !single {
			return f, "", false
		}
		*addr.out = ip.String()
	}
	service := intent.Service
	if _, err := traffic.ParsePortRange(service); err == nil {
		service = "tcp/" + service
	}
	ss, err := traffic.ParseServiceSet(service)
	if err != nil {
		return f, "", false
	}
	svc := slices.Collect(ss.All())
	if len(svc) != 1 || !svc[0].Src.IsAny() || svc[0].ProtocolLow != svc[0].ProtocolHigh || !svc[0].ProtocolLow.HasPorts() || svc[0].Dst.High != svc[0].Dst.Low {
		return f, "", false
	}
	f.Protocol, f.Port = svc[0].ProtocolLow.String(), int(svc[0].Dst.Low)
	for _, rule := range live.Rules {
		if rule.UUID == f.RuleID {
			action := strings.ToLower(rule.Action)
			if action == "log" {
				action = "alert"
			}
			return f, action, true
		}
	}
	return f, "", false
}

// PlanCloudRollback generates a distinct approval using only provider identities
// and the verified prefix recorded by the original execution.
func PlanCloudRollback(ctx context.Context, root, original string) (CloudOrder, error) {
	p, err := buildCloudRollback(ctx, root, original, nil)
	if err != nil {
		return CloudOrder{}, err
	}
	return p, saveCloudOrder(ctx, root, p)
}

// A replacement can only follow an attested non-dispatch. Rebuild this
// binding under the account lock at execution, even for imported approvals.
func previousCloudRollback(ctx context.Context, files *store.Store, p CloudOrder, review *CloudOrder) (string, error) {
	previous, err := linkedCloudRollback(ctx, files, p.Digest)
	if err != nil {
		return "", err
	}
	// Reading the linked approval is required for receipt verification after
	// interruption or completion. Its existing receipt prevents any replay.
	if review != nil && previous.Digest == review.Digest {
		return review.PreviousRollback, nil
	}
	if previous.Digest != "" && (previous.Status != "not_sent" || len(previous.Steps) != 0 ||
		previous.ID == "" || previous.StartedAt.IsZero() || !previous.ConfirmedAt.IsZero()) {
		return "", errors.New("cloud rollback: previous rollback dispatched or unresolved")
	}
	pending, err := readCloudPending(ctx, files, cloudPendingPath(p.Baseline.Target.AccountID))
	if err != nil {
		return "", err
	}
	if pending != "" && pending != p.Digest {
		return "", errors.New("cloud rollback: resolve the pending approval first")
	}
	return previous.Digest, nil
}

func buildCloudRollback(ctx context.Context, root, original string, review *CloudOrder) (CloudOrder, error) {
	p, err := readCloudOrder(ctx, root, original)
	if err != nil {
		return CloudOrder{}, err
	}
	if p.Original != "" {
		return CloudOrder{}, errors.New("cloud rollback: original forward order required")
	}
	files, err := store.OpenExisting(root)
	if err != nil {
		return CloudOrder{}, err
	}
	h, err := readCloudResult(ctx, files, p, "apply")
	if err != nil {
		return CloudOrder{}, err
	}
	if h.ControlPlane != "confirmed" || len(h.Steps) == 0 || (h.Status != "partial" && h.Status != "confirmed") {
		return CloudOrder{}, errors.New("cloud rollback: verify the actual applied prefix first")
	}
	previous, err := previousCloudRollback(ctx, files, p, review)
	if err != nil {
		return CloudOrder{}, err
	}
	forward, err := v.ParseScript(p.Forward)
	if err != nil {
		return CloudOrder{}, err
	}
	run := cloudRun{order: p, result: h, script: forward, files: files}
	live, err := run.readConfirmed(ctx)
	if err != nil {
		return CloudOrder{}, err
	}
	if err := run.matchesPrefix(live); err != nil {
		return CloudOrder{}, err
	}
	forward.Operations = forward.Operations[:len(h.Steps)]
	_, inverse, err := v.Simulate(p.Baseline, forward)
	if err != nil {
		return CloudOrder{}, err
	}
	bindings := run.bindings()
	for i, op := range inverse.Operations {
		inverse.Operations[i], err = bindCloudOperation(op, bindings)
		if err != nil {
			return CloudOrder{}, err
		}
	}
	restored, _, err := v.Simulate(live, inverse)
	if err != nil {
		return CloudOrder{}, err
	}
	if err := requireCloudMatch(p.Baseline, restored, nil); err != nil {
		return CloudOrder{}, fmt.Errorf("cloud rollback: cannot restore original scoped policy: %w", err)
	}
	undo, err := buildCloudOrder(ctx, live, p.Intent, inverse, original)
	if err != nil || previous == "" {
		return undo, err
	}
	// Re-approval is explicit and bound to the last proven non-dispatch.
	// The old digest retains its immutable refusal and can never write again.
	undo.PreviousRollback = previous
	undo.Digest, err = cloudOrderDigest(undo)
	return undo, err
}
