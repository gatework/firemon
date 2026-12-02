package workflow

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

func (s *simulatedCloud) Execute(_ context.Context, target v.Target, op v.Operation) (aliyun.Receipt, error) {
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
	cached, err := LoadCloudSnapshot(ctx, root, p.Baseline.Target)
	if err != nil || len(cached.Rules) != 1 || cached.Rules[0].UUID != r.Steps[0].UUID {
		t.Fatalf("cached actual readback: %+v, %v", cached, err)
	}
	repeat, err := RunCloud(ctx, root, p.Digest, "apply", p.Digest, nil)
	if err != nil || !repeat.Previous || api.writes != 1 {
		t.Fatalf("repeated apply: %+v %v", repeat, err)
	}
	for _, bad := range []func(*aliyun.Log){
		func(log *aliyun.Log) { log.RuleID = "other-rule" },
		func(log *aliyun.Log) { log.Source = "192.0.2.211" },
		func(log *aliyun.Log) { log.Start = p.Baseline.ObservedAt },
		func(log *aliyun.Log) { log.Action = "accept" },
	} {
		api.logMutation = bad
		r, err = RunCloud(ctx, root, p.Digest, "verify", "", api)
		if err != nil || r.DataPlane != "pending" {
			t.Fatalf("unbound log: %+v %v", r, err)
		}
	}
	api.logMutation = nil
	r, err = RunCloud(ctx, root, p.Digest, "verify", "", api)
	if err != nil || r.DataPlane != "confirmed" || r.Log == nil {
		t.Fatalf("verified traffic: %+v %v", r, err)
	}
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
			if _, err := RunCloud(ctx, root, p.Digest, "apply", p.Digest, api); err == nil {
				t.Fatal("missing identity accepted")
			}
			if _, err := RunCloud(ctx, root, p.Digest, "apply", p.Digest, api); err == nil || api.writes != 1 {
				t.Fatal("replayed an uncertain write")
			}
			if _, err := RunCloud(ctx, root, p.Digest, "verify", "", api); err == nil || api.writes != 1 {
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
	errs := make(chan error, 2)
	for range 2 {
		go func() { _, err := RunCloud(t.Context(), root, p.Digest, "apply", p.Digest, api); errs <- err }()
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if api.writes != 1 {
		t.Fatalf("wrote %d times", api.writes)
	}
}
