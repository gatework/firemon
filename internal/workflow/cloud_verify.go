package workflow

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/store"

	"github.com/gatework/firemon/adapter/aliyun"
	"github.com/gatework/firemon/traffic"
	v "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

func (r *cloudRun) verify(ctx context.Context) error {
	if len(r.result.Steps) == 0 {
		// Nothing was dispatched. Release the account even if the process
		// stopped after acquiring its marker but before recording a step.
		if _, err := r.collect(ctx); err != nil {
			return err
		}
		if err := r.clearPending(ctx); err != nil {
			return err
		}
		return errors.New("cloud change: no operation was dispatched")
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

func (r *cloudRun) clearPending(ctx context.Context) error {
	pending, err := r.pending(ctx)
	if err != nil {
		return err
	}
	if pending == r.order.Digest {
		return r.files.Remove(r.marker)
	}
	return nil
}

func (r *cloudRun) observe(ctx context.Context) error {
	live, err := r.collect(ctx)
	if err != nil {
		return err
	}
	if err := r.matchesPrefix(live); err != nil {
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
	filter, action, ok := r.logFilter(live)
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

func (r *cloudRun) logFilter(live v.Snapshot) (aliyun.LogFilter, string, bool) {
	intent := r.order.Intent
	d, err := v.Query(live, intent)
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
	p, err := buildCloudRollback(ctx, root, original)
	if err != nil {
		return CloudOrder{}, err
	}
	return p, saveCloudOrder(ctx, root, p)
}

func buildCloudRollback(ctx context.Context, root, original string) (CloudOrder, error) {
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
	return buildCloudOrder(live, p.Intent, inverse, original)
}
