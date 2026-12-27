package workflow

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/store"

	"github.com/gatework/firemon/adapter/aliyun"
	v "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

type simulatedCloud struct {
	live        v.Snapshot
	writes      int
	loseReceipt int
	wrongUUID   bool
	refuseStep  int
	logMutation func(*aliyun.Log)
}

func (s *simulatedCloud) Collect(_ context.Context, t v.Target) (v.Snapshot, error) {
	if t != s.live.Target {
		return v.Snapshot{}, errors.New("unknown target")
	}
	s.live.ObservedAt = time.Now().UTC()
	return s.live, nil
}

func (s *simulatedCloud) Execute(_ context.Context, expected v.Snapshot, op v.Operation) (aliyun.Receipt, error) {
	target := expected.Target
	if err := requireCloudMatch(expected, s.live, nil); err != nil {
		return aliyun.Receipt{}, errors.Join(aliyun.ErrNotSent, err)
	}
	if s.refuseStep == s.writes+1 {
		return aliyun.Receipt{}, aliyun.ErrNotSent
	}
	next, _, err := v.Simulate(s.live, v.Script{Target: target, Operations: []v.Operation{op}})
	if err != nil {
		return aliyun.Receipt{}, err
	}
	s.writes++
	r := aliyun.Receipt{RequestID: fmt.Sprintf("request-%d", s.writes)}
	if op.Verb == "create" {
		r.UUID = fmt.Sprintf("provider-uuid-%d", s.writes)
		for i := range next.Rules {
			if next.Rules[i].UUID == "$"+op.Ref {
				next.Rules[i].UUID = r.UUID
			}
		}
		for i := range next.Books {
			if next.Books[i].UUID == "$"+op.Ref {
				next.Books[i].UUID = r.UUID
			}
		}
	}
	s.live = next
	if s.loseReceipt == s.writes {
		return aliyun.Receipt{}, errors.New("response lost after dispatch")
	}
	if s.wrongUUID {
		r.UUID = "wrong-identity"
	}
	return r, nil
}

func (s *simulatedCloud) TrafficLogs(_ context.Context, target v.Target, f aliyun.LogFilter) ([]aliyun.Log, error) {
	row := aliyun.Log{RuleID: f.RuleID, Source: f.Source, Destination: f.Destination, Protocol: f.Protocol, Port: f.Port, Direction: target.Direction, Action: "drop", Start: f.End, End: f.End, RequestID: "describe-log-id"}
	if s.logMutation != nil {
		s.logMutation(&row)
	}
	return []aliyun.Log{row}, nil
}

func cloudScenario(t *testing.T) (string, *simulatedCloud, CloudOrder) {
	t.Helper()
	target := v.Target{ID: "internet-egress", AccountID: "10001", Region: "cn-shanghai", Boundary: "internet", Direction: "out", IPVersion: "4"}
	src := "198.51.100.12"
	s := v.Snapshot{Target: target, Protected: true, Complete: true, ObservedAt: time.Now().UTC(), EngineMode: "loose", Protection: []v.Protection{{Region: target.Region, Address: src, Status: "open"}}}
	root := t.TempDir()
	intent := v.Intent{Source: src, Destination: "203.0.113.9", Service: "443", Action: "drop"}
	script, err := v.Design(s, intent)
	if err != nil {
		t.Fatal(err)
	}
	p, err := SealCloud(t.Context(), root, s, intent, script)
	if err != nil {
		t.Fatal(err)
	}
	return root, &simulatedCloud{live: s}, p
}

func TestCloudApplyVerifyAndRollback(t *testing.T) {
	root, api, p := cloudScenario(t)
	ctx := t.Context()
	if _, err := RunCloud(ctx, root, p.Digest, "apply", "", api); err == nil || api.writes != 0 {
		t.Fatal("default write accepted")
	}
	r, err := RunCloud(ctx, root, p.Digest, "apply", p.Digest, api)
	if err != nil || r.Status != "confirmed" || r.DataPlane != "pending" || len(r.Steps) != 1 {
		t.Fatalf("apply: %+v %v", r, err)
	}
	first := r.ID
	if len(first) != 32 || r.Origin != first || r.Operation != "apply" {
		t.Fatalf("missing provider execution binding: %+v", r)
	}
	cached, err := LoadCloudSnapshot(ctx, root, p.Baseline.Target)
	if err != nil || len(cached.Rules) != 1 || cached.Rules[0].UUID != r.Steps[0].UUID {
		t.Fatalf("cached actual readback: %+v, %v", cached, err)
	}
	repeat, err := RunCloud(ctx, root, p.Digest, "apply", p.Digest, nil)
	if err != nil || !repeat.Previous || repeat.Origin != first || len(repeat.ID) != 32 || first == repeat.ID || api.writes != 1 {
		t.Fatalf("repeated apply: %+v %v", repeat, err)
	}
	if _, _, err := CloudVerificationSource(ctx, root, p.Digest); !errors.Is(err, ErrCloudVerificationSource) {
		t.Fatalf("new approval digest authorized a verification: %v", err)
	}
	for _, bad := range []func(*aliyun.Log){
		func(log *aliyun.Log) { log.RuleID = "other-rule" },
		func(log *aliyun.Log) { log.Source = "192.0.2.211" },
		func(log *aliyun.Log) { log.Start = p.Baseline.ObservedAt },
		func(log *aliyun.Log) { log.Action = "accept" },
	} {
		api.logMutation = bad
		r, err = RunCloud(ctx, root, first, "verify", "", api)
		if err != nil || r.DataPlane != "pending" {
			t.Fatalf("unbound log: %+v %v", r, err)
		}
	}
	api.logMutation = nil
	r, err = RunCloud(ctx, root, repeat.ID, "verify", "", api)
	if err != nil || r.DataPlane != "confirmed" || r.Log == nil || len(r.ID) != 32 || r.Source != repeat.ID || r.Origin != first || r.Operation != "verify" || r.ID == repeat.ID {
		t.Fatalf("verified traffic: %+v %v", r, err)
	}
	for _, id := range []string{first, repeat.ID, r.ID} {
		shown, found, err := ShowCloudAttempt(ctx, root, id)
		if err != nil || !found || shown.ID != id || shown.Origin != first || (shown.DataPlane == "confirmed") != (id == r.ID) {
			t.Fatalf("lost execution-specific evidence: %+v, %v", shown, err)
		}
	}
	if _, _, err := CloudVerificationSource(ctx, root, r.ID); !errors.Is(err, ErrCloudVerificationSource) {
		t.Fatalf("a verify receipt was accepted as a write: %v", err)
	}
	failed, err := RunCloud(ctx, root, first, "verify", "", nil)
	if err == nil || failed.Source != first || failed.ControlPlane != "pending" || failed.DataPlane != "pending" || failed.Log != nil || failed.Snapshot != "" {
		t.Fatalf("failed verification reused previous evidence: %+v, %v", failed, err)
	}
	api.logMutation = func(row *aliyun.Log) { row.RuleID = "other-rule" }
	current, err := RunCloud(ctx, root, first, "verify", "", api)
	if err != nil || current.ControlPlane != "confirmed" || current.DataPlane != "pending" || current.Log != nil || api.writes != 1 {
		t.Fatalf("verification with no matching traffic: %+v, %v", current, err)
	}
	previous, found, err := ShowCloudAttempt(ctx, root, r.ID)
	if err != nil || !found || previous.DataPlane != "confirmed" {
		t.Fatalf("lost historical verification: %+v, %v", previous, err)
	}
	api.logMutation = nil
	rollback, err := PlanCloudRollback(ctx, root, p.Digest)
	if err != nil || rollback.Digest == p.Digest || !strings.Contains(rollback.Forward, r.Steps[0].UUID) {
		t.Fatalf("rollback approval: %+v %v", rollback, err)
	}
	if _, err := RunCloud(ctx, root, rollback.Digest, "rollback", p.Digest, api); err == nil {
		t.Fatal("forward digest accepted for rollback")
	}
	r, err = RunCloud(ctx, root, rollback.Digest, "rollback", rollback.Digest, api)
	if err != nil || r.ControlPlane != "confirmed" || api.writes != 2 || len(api.live.Rules) != 0 {
		t.Fatalf("rollback: %+v %v", r, err)
	}
	original, err := CloudHistory(ctx, root, p.Digest, "verify")
	if err != nil || original.Status != "rolled_back" || original.DataPlane == "confirmed" {
		t.Fatalf("superseded approval: %+v %v", original, err)
	}

}

func TestCloudExistingReceiptBlocksReplayWithMissingEvidence(t *testing.T) {
	for _, tc := range []struct {
		name     string
		rollback bool
		missing  string
	}{
		{"forward readback", false, "readback-1.json"},
		{"linked rollback receipt", true, "result.json"},
		{"linked rollback readback", true, "readback-1.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, api, plan := cloudScenario(t)
			ctx := t.Context()
			if _, err := RunCloud(ctx, root, plan.Digest, "apply", plan.Digest, api); err != nil {
				t.Fatal(err)
			}
			evidencePlan := plan
			if tc.rollback {
				rollback, err := PlanCloudRollback(ctx, root, plan.Digest)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := RunCloud(ctx, root, rollback.Digest, "rollback", rollback.Digest, api); err != nil {
					t.Fatal(err)
				}
				evidencePlan = rollback
			}
			receipt := filepath.Join(root, cloudResultPath(plan.Digest))
			before, err := os.ReadFile(receipt)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(root, "cloud", "plans", evidencePlan.Digest, tc.missing)); err != nil {
				t.Fatal(err)
			}
			api.live = plan.Baseline
			writes := api.writes
			opened := false
			_, err = RunCloudWithClient(ctx, root, plan.Digest, "apply", plan.Digest, func() (CloudAPI, error) {
				opened = true
				return api, nil
			})
			if err == nil || opened || api.writes != writes {
				t.Errorf("replayed with missing evidence: opened %t, writes %d -> %d, err %v", opened, writes, api.writes, err)
			}
			after, err := os.ReadFile(receipt)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("original receipt changed: %v", err)
			}
		})
	}
}

func TestCloudOrderTamperingAndDrift(t *testing.T) {
	root, api, p := cloudScenario(t)
	ctx := t.Context()
	unopened := filepath.Join(root, "no-read-side-effects")
	checked, err := VerifyCloudOrder(ctx, unopened, p)
	if err != nil || checked.Digest != p.Digest {
		t.Fatalf("portable read-only review: %+v %v", checked, err)
	}
	if _, err := os.Stat(unopened); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("cloud review created state: %v", err)
	}
	ok, err := CloudOrderExists(ctx, filepath.Join(root, "missing-root"), p.Digest)
	if err != nil || ok {
		t.Fatalf("physical journal fallback: %v %v", ok, err)
	}
	altered := p
	altered.Intent.Destination = "203.0.113.10"
	if _, err := ImportCloud(ctx, root, altered); err == nil {
		t.Fatal("modified intent accepted under original digest")
	}
	broad := strings.ReplaceAll(p.Forward, "203.0.113.9/32", "0.0.0.0/0")
	if broad == p.Forward {
		t.Fatal("fixture did not contain the destination CIDR")
	}
	if _, err := ReviewCloud(ctx, root, p.Digest, broad); err == nil {
		t.Fatal("broadened edit passed proof")
	}
	edited := strings.ReplaceAll(p.Forward, "Firemon ACL", "ticket-121")
	review, err := ReviewCloud(ctx, root, p.Digest, edited)
	if err != nil || review.Digest == p.Digest {
		t.Fatalf("re-review: %+v %v", review, err)
	}
	api.live.Books = []v.Book{{UUID: "extra", Name: "another", Type: "ip", Members: []string{"192.0.2.2/32"}}}
	if _, err := RunCloud(ctx, root, p.Digest, "apply", p.Digest, api); err == nil || api.writes != 0 {
		t.Fatal("wrote after baseline drift")
	}
}

func TestCloudLostCreateNeverAdoptsMatchingRule(t *testing.T) {
	for _, tt := range []struct {
		name    string
		lost    int
		wrongID bool
	}{{"response lost", 1, false}, {"mismatched receipt", 0, true}} {
		t.Run(tt.name, func(t *testing.T) {
			root, api, p := cloudScenario(t)
			api.loseReceipt, api.wrongUUID = tt.lost, tt.wrongID
			ctx := t.Context()
			r, err := RunCloud(ctx, root, p.Digest, "apply", p.Digest, api)
			if err == nil || len(r.ID) != 32 {
				t.Fatal("missing identity accepted or lost invocation")
			}
			if _, err := RunCloud(ctx, root, p.Digest, "apply", p.Digest, api); err == nil || api.writes != 1 {
				t.Fatal("replayed an uncertain write")
			}
			if _, err := RunCloud(ctx, root, r.ID, "verify", "", api); err == nil || errors.Is(err, ErrCloudVerificationSource) || api.writes != 1 {
				t.Fatal("reconciled from identical rule content without matching identity")
			}
			if _, err := PlanCloudRollback(ctx, root, p.Digest); err == nil {
				t.Fatal("permitted an unbound delete")
			}
			other, err := ReviewCloud(ctx, root, p.Digest, strings.ReplaceAll(p.Forward, "Firemon ACL", "other"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := RunCloud(ctx, root, other.Digest, "apply", other.Digest, api); err == nil || api.writes != 1 {
				t.Fatal("accepted conflicting write during reconciliation")
			}
		})
	}
}

func TestCloudPartialRollbackUsesOnlyAcknowledgedPrefix(t *testing.T) {
	root, api, p := cloudScenario(t)
	intent := p.Intent
	intent.Service = "tcp/80,tcp/443"
	script, err := v.Design(p.Baseline, intent)
	if err != nil || len(script.Operations) != 2 {
		t.Fatalf("two-policy design: %+v %v", script, err)
	}
	p, err = SealCloud(t.Context(), root, p.Baseline, intent, script)
	if err != nil {
		t.Fatal(err)
	}
	api.refuseStep = 2
	r, err := RunCloud(t.Context(), root, p.Digest, "apply", p.Digest, api)
	if !errors.Is(err, aliyun.ErrNotSent) || r.Status != "partial" || len(r.Steps) != 1 || r.NotSent == nil || api.writes != 1 {
		t.Fatalf("partial outcome: %+v %v", r, err)
	}
	if _, err := RunCloud(t.Context(), root, p.Digest, "apply", p.Digest, api); err == nil || api.writes != 1 {
		t.Fatal("resent a partial script")
	}
	undo, err := PlanCloudRollback(t.Context(), root, p.Digest)
	if err != nil {
		t.Fatal(err)
	}
	rollback, err := v.ParseScript(undo.Forward)
	if err != nil || len(rollback.Operations) != 1 || rollback.Operations[0].UUID != r.Steps[0].UUID {
		t.Fatalf("partial reverse: %+v %v", rollback, err)
	}
	api.refuseStep = 0
	result, err := RunCloud(t.Context(), root, undo.Digest, "rollback", undo.Digest, api)
	if err != nil || result.Status != "confirmed" || api.writes != 2 || len(api.live.Rules) != 0 {
		t.Fatalf("partial rollback: %+v %v", result, err)
	}
}

func TestCloudConcurrentAppliesDispatchOnce(t *testing.T) {
	root, api, p := cloudScenario(t)
	type invocation struct {
		result CloudResult
		err    error
	}
	attempts := make(chan invocation, 2)
	for range 2 {
		go func() {
			r, err := RunCloud(t.Context(), root, p.Digest, "apply", p.Digest, api)
			attempts <- invocation{r, err}
		}()
	}
	a, b := <-attempts, <-attempts
	if a.err != nil || b.err != nil || a.result.ID == b.result.ID || a.result.Origin != b.result.Origin || a.result.Previous == b.result.Previous {
		t.Fatalf("concurrent invocations: %+v %+v", a, b)
	}
	if api.writes != 1 {
		t.Fatalf("wrote %d times", api.writes)
	}
}

func TestCloudExecutionIDBeforeDispatchAndLegacyReadback(t *testing.T) {
	root, api, p := cloudScenario(t)
	ctx := t.Context()
	if _, _, err := CloudVerificationSource(ctx, root, p.Digest); !errors.Is(err, ErrCloudVerificationSource) {
		t.Fatalf("unexecuted approval accepted: %v", err)
	}
	bad, err := RunCloudWithClient(ctx, root, p.Digest, "apply", p.Digest, func() (CloudAPI, error) { return nil, errors.New("SDK unavailable") })
	if err == nil || len(bad.ID) != 32 || bad.Status != "not_sent" || bad.Origin != "" {
		t.Fatalf("missing failed attempt: %+v, %v", bad, err)
	}
	ready, err := RunCloud(ctx, root, p.Digest, "apply", p.Digest, api)
	if err != nil || api.writes != 1 {
		t.Fatal(ready, err)
	}
	if _, _, err := CloudVerificationSource(ctx, root, bad.ID); !errors.Is(err, ErrCloudVerificationSource) {
		t.Fatalf("no-write invocation adopted another invocation's write: %v", err)
	}
	// Reproduce v0.17 storage: only the plan-scoped provider receipt identifies the write.
	files, err := store.OpenExisting(root)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := CloudHistory(ctx, root, p.Digest, "")
	if err != nil {
		t.Fatal(err)
	}
	legacy.ID = ""
	if _, err := files.WriteJSON(ctx, cloudResultPath(p.Digest), legacy); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(root, "cloud", "attempts")); err != nil {
		t.Fatal(err)
	}
	got, found, err := CloudVerificationSource(ctx, root, p.Digest)
	if err != nil || !found || got.Steps[0].UUID != ready.Steps[0].UUID {
		t.Fatal(got, err)
	}
	if _, err := os.Stat(filepath.Join(root, "cloud", "attempts")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("historical lookup created an attempt")
	}
	verified, err := RunCloud(ctx, root, p.Digest, "verify", "", api)
	if err != nil || len(verified.ID) != 32 || verified.Origin != p.Digest || verified.Source != p.Digest || verified.DataPlane != "confirmed" || api.writes != 1 {
		t.Fatalf("legacy provider receipt was lost or replayed: %+v %v", verified, err)
	}
	repeat, err := RunCloud(ctx, root, p.Digest, "apply", p.Digest, nil)
	if err != nil || !repeat.Previous || repeat.Origin != p.Digest || repeat.ID == verified.ID {
		t.Fatalf("new invocation of a legacy approval: %+v %v", repeat, err)
	}
	if _, found, err := CloudVerificationSource(ctx, root, repeat.ID); err != nil || !found {
		t.Fatalf("repeat lost its historical binding: %v", err)
	}
}

// Change a selector after the workflow's last read, retaining the UUID,
// position, policy count and all other identifying metadata.
type driftAtDispatch struct{ *simulatedCloud }

func (d driftAtDispatch) Execute(ctx context.Context, expected v.Snapshot, op v.Operation) (aliyun.Receipt, error) {
	if d.writes == 1 {
		d.live.Rules[0].DestPort = "8443/8443"
	}
	if err := requireCloudMatch(expected, d.live, nil); err != nil {
		return aliyun.Receipt{}, errors.Join(aliyun.ErrNotSent, aliyun.ErrDrift, err)
	}
	return d.simulatedCloud.Execute(ctx, expected, op)
}

func TestCloudDriftAtDispatch(t *testing.T) {
	t.Parallel()
	t.Run("rollback", func(t *testing.T) {
		t.Parallel()
		root, api, order := cloudScenario(t)
		ctx := t.Context()
		if _, err := RunCloud(ctx, root, order.Digest, "apply", order.Digest, api); err != nil {
			t.Fatal(err)
		}
		undo, err := PlanCloudRollback(ctx, root, order.Digest)
		if err != nil {
			t.Fatal(err)
		}
		result, err := RunCloud(ctx, root, undo.Digest, "rollback", undo.Digest, driftAtDispatch{api})
		if !errors.Is(err, aliyun.ErrDrift) || result.Status != "not_sent" || api.writes != 1 || len(result.Steps) != 0 {
			t.Fatalf("dispatch of stale rollback: %s writes=%d err=%v", result.Status, api.writes, err)
		}
		if _, err := LoadCloudSnapshot(ctx, root, order.Baseline.Target); err == nil {
			t.Fatal("stale observation was selected after discovering drift")
		}
	})
	t.Run("second operation", func(t *testing.T) {
		t.Parallel()
		root, api, order := cloudScenario(t)
		ctx := t.Context()
		in := order.Intent
		in.Service = "tcp/80,tcp/443"
		script, err := v.Design(order.Baseline, in)
		if err != nil {
			t.Fatal(err)
		}
		order, err = SealCloud(ctx, root, order.Baseline, in, script)
		if err != nil {
			t.Fatal(err)
		}
		result, err := RunCloud(ctx, root, order.Digest, "apply", order.Digest, driftAtDispatch{api})
		if !errors.Is(err, aliyun.ErrDrift) || result.Status != "partial" || api.writes != 1 || len(result.Steps) != 1 || result.NotSent == nil || result.NotSent.Index != 2 {
			t.Fatalf("stale prefix: %s writes=%d err=%v", result.Status, api.writes, err)
		}
		if _, err := LoadCloudSnapshot(ctx, root, order.Baseline.Target); err == nil {
			t.Fatal("offered partial prefix as latest")
		}
	})
}

type skewedCloud struct {
	*simulatedCloud
	skew       time.Duration
	afterWrite bool
}

func (s skewedCloud) Collect(ctx context.Context, t v.Target) (v.Snapshot, error) {
	snap, err := s.simulatedCloud.Collect(ctx, t)
	if !s.afterWrite || s.writes > 0 {
		snap.ObservedAt = snap.ObservedAt.Add(s.skew)
	}
	return snap, err
}

func TestCloudLiveObservationWindow(t *testing.T) {
	for _, skew := range []time.Duration{-time.Hour, time.Hour} {
		t.Run(skew.String(), func(t *testing.T) {
			ctx := t.Context()
			root, api, p := cloudScenario(t)
			bad := skewedCloud{simulatedCloud: api, skew: skew}
			if _, err := CollectCloudSnapshot(ctx, root, p.Baseline.Target, bad.Collect); err == nil {
				t.Error("published out-of-window live observation")
			}
			if _, err := RunCloud(ctx, root, p.Digest, "apply", p.Digest, bad); err == nil || api.writes != 0 {
				t.Fatalf("accepted invalid preflight: writes=%d err=%v", api.writes, err)
			}
		})
		t.Run("readback/"+skew.String(), func(t *testing.T) {
			ctx := t.Context()
			root, api, p := cloudScenario(t)
			bad := skewedCloud{simulatedCloud: api, skew: skew, afterWrite: true}
			r, err := RunCloud(ctx, root, p.Digest, "apply", p.Digest, bad)
			if err == nil || r.Status != "pending" || api.writes != 1 {
				t.Fatalf("unproven readback: status=%q writes=%d err=%v", r.Status, api.writes, err)
			}
			if _, err := RunCloud(ctx, root, p.Digest, "apply", p.Digest, api); err == nil || api.writes != 1 {
				t.Fatalf("retried pending change: writes=%d err=%v", api.writes, err)
			}
			verified, err := RunCloud(ctx, root, r.ID, "verify", "", api)
			if err != nil || verified.Status != "confirmed" || api.writes != 1 {
				t.Fatalf("fresh verification: status=%q writes=%d err=%v", verified.Status, api.writes, err)
			}
		})
	}
}
