package cli_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/firemon/adapter/aliyun"
	"github.com/gatework/firemon/internal/cli"
	"github.com/gatework/firemon/internal/workflow"
	cloud "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

const liveCloudRuleID = "acl-issued-by-provider"

// liveCloudTable is an independent two-state provider. It returns its own
// resource identity, ordered ACL readback and an exact post-change session.
type liveCloudTable struct {
	table         cloud.Snapshot
	reads, writes int
}

func (api *liveCloudTable) Collect(_ context.Context, target cloud.Target) (cloud.Snapshot, error) {
	if target != api.table.Target {
		return cloud.Snapshot{}, fmt.Errorf("unexpected table %v", target)
	}
	api.reads++
	result := api.table
	result.Rules = slices.Clone(result.Rules)
	result.ObservedAt = time.Now().UTC()
	return result, nil
}
func (api *liveCloudTable) Execute(_ context.Context, expected cloud.Snapshot, op cloud.Operation) (aliyun.Receipt, error) {
	target := expected.Target
	if ok, err := cloud.Matches(expected, api.table, nil); !ok || err != nil {
		return aliyun.Receipt{}, fmt.Errorf("%w: unexpected prefix on %v", aliyun.ErrNotSent, target)
	}
	if target != api.table.Target || op.Kind != "policy" {
		return aliyun.Receipt{}, fmt.Errorf("unexpected operation on %v", target)
	}
	switch {
	case api.writes == 0 && op.Verb == "create" && op.Before == "lab-deny-office" && op.UUID == "" && op.Rule != nil:
		rule := *op.Rule
		if rule.Source != "192.0.2.45/32" || rule.Destination != "203.0.113.80/32" || rule.DestPort != "443/443" || rule.Action != "accept" {
			return aliyun.Receipt{}, fmt.Errorf("unexpected provider ACL: %+v", rule)
		}
		rule.UUID, rule.Order = liveCloudRuleID, 1
		old := api.table.Rules[0]
		old.Order = 2
		api.table.Rules = []cloud.Rule{rule, old}
		api.writes++
		return aliyun.Receipt{RequestID: "api-create", UUID: liveCloudRuleID}, nil
	case api.writes == 1 && op.Verb == "delete" && op.UUID == liveCloudRuleID:
		old := api.table.Rules[1]
		old.Order = 1
		api.table.Rules = []cloud.Rule{old}
		api.writes++
		return aliyun.Receipt{RequestID: "api-delete"}, nil
	default:
		return aliyun.Receipt{}, fmt.Errorf("unexpected or repeated write: %+v", op)
	}
}
func (api *liveCloudTable) TrafficLogs(_ context.Context, target cloud.Target, f aliyun.LogFilter) ([]aliyun.Log, error) {
	if api.writes != 1 || target != api.table.Target || f.RuleID != liveCloudRuleID || f.Source != "192.0.2.45" || f.Destination != "203.0.113.80" || !strings.EqualFold(f.Protocol, "tcp") || f.Port != 443 || f.Start.IsZero() || f.End.Before(f.Start) {
		return nil, fmt.Errorf("unexpected evidence filter: %+v", f)
	}
	return []aliyun.Log{{RuleID: liveCloudRuleID, RequestID: "api-access-log", Source: "192.0.2.45", Destination: "203.0.113.80", Direction: "in", Protocol: "tcp", Port: 443, Action: "accept", Start: f.End, End: f.End}}, nil
}

func TestCloudLiveChangeRefreshesOfflineCLI(t *testing.T) {
	const fixtures = "../../testdata/cloudfw/"
	var api liveCloudTable
	raw, err := os.ReadFile(fixtures + "internet-in.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &api.table); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"HOME": t.TempDir(), "GATEWORK_DATA_HOME": t.TempDir()}
	run := func(want int, args ...string) json.RawMessage {
		t.Helper()
		var out, diag bytes.Buffer
		deps := cli.Deps{Environ: env, Getenv: func(name string) string { return env[name] }, Stdin: strings.NewReader(""), Stdout: &out, Stderr: &diag,
			CloudClient: func(region string) (workflow.CloudAPI, error) {
				if region != api.table.Target.Region {
					return nil, fmt.Errorf("wrong API region %q", region)
				}
				return &api, nil
			}}
		code := cli.Run(t.Context(), append(slices.Clone(args), "--json"), deps)
		if code != want {
			t.Fatalf("%v: got %d want %d\n%s\n%s", args, code, want, out.String(), diag.String())
		}
		var doc struct{ Result json.RawMessage }
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil || len(doc.Result) == 0 {
			t.Fatalf("%v: %v\n%s", args, err, out.String())
		}
		if args[0] == "change" {
			resultJSON(t, "change."+strings.TrimPrefix(args[1], "--"), out.String())
		}
		return doc.Result
	}
	selected := []string{"--topology", fixtures + "topology.yaml", "--cloud-target", api.table.Target.ID}
	run(cli.ExitOK, append([]string{"collect"}, selected...)...)
	query := append([]string{"search", "--src", "192.0.2.45", "--dst", "203.0.113.80", "--service", "443"}, selected...)
	search := func(want int, extra ...string) (cloud.Decision, string) {
		t.Helper()
		reads := api.reads
		result := run(want, append(slices.Clone(query), extra...)...)
		var report struct {
			Decision cloud.Decision
			Artifact string
		}
		if err := json.Unmarshal(result, &report); err != nil {
			t.Fatal(err)
		}
		if api.reads != reads {
			t.Fatal("offline query contacted cloud API")
		}
		return report.Decision, report.Artifact
	}
	outdir := t.TempDir()
	prior, path := search(cli.ExitFindings, "--override-deny", "--plan-out", outdir)
	if prior.Verdict != "denied" || !slices.Equal(prior.Matches, []string{"lab-deny-office"}) || filepath.Dir(path) != outdir {
		t.Fatal(prior, path)
	}
	var order workflow.CloudOrder
	if err := json.Unmarshal(run(cli.ExitOK, "change", "--plan", "--plan-file", path), &order); err != nil {
		t.Fatal(err)
	}
	if order.Digest == "" || filepath.Base(path) != order.Digest+".cloudplan" || api.writes != 0 {
		t.Fatal("unsealed approval or unexpected write", order.Digest)
	}
	receipt := func(want int, args ...string) workflow.CloudResult {
		t.Helper()
		var r workflow.CloudResult
		if err := json.Unmarshal(run(want, args...), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := receipt(cli.ExitOK, "change", "--apply", order.Digest, "--confirm", order.Digest)
	if len(r.ID) != 32 || r.Operation != "apply" || r.ControlPlane != "confirmed" || r.DataPlane != "pending" || len(r.Steps) != 1 || r.Steps[0].UUID != liveCloudRuleID || api.writes != 1 {
		t.Fatalf("apply: %+v", r)
	}
	allowed, _ := search(cli.ExitOK, "--no-design")
	if allowed.Default || allowed.Verdict != "allowed" || !slices.Equal(allowed.Matches, []string{liveCloudRuleID}) {
		t.Fatalf("post-apply query: %+v", allowed)
	}
	dbPath, err := environment.Path(bootstrap.VersionedDir(env["GATEWORK_DATA_HOME"]), "default")
	if err != nil {
		t.Fatal(err)
	}
	if err = environment.Read(t.Context(), dbPath, func(db *sql.DB) error {
		var id, state, owner string
		err := db.QueryRowContext(t.Context(), "SELECT a.plan_id,a.status,p.module FROM v1_attempts a JOIN v1_plans p ON p.plan_id=a.plan_id WHERE a.attempt_id=?", r.ID).Scan(&id, &state, &owner)
		if err == nil && (id != order.Digest || state != r.Status || owner != "firemon") {
			t.Fatalf("indexed cloud receipt: %s %s %s", id, state, owner)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	applied := r.ID
	shown := receipt(cli.ExitOK, "change", "--show", applied)
	if shown.ID != applied || shown.Digest != order.Digest {
		t.Fatal("apply receipt lookup", shown)
	}
	r = receipt(cli.ExitOK, "change", "--verify", applied)
	if len(r.ID) != 32 || r.ID == applied || r.Source != applied || r.Operation != "verify" || r.DataPlane != "confirmed" || r.Log == nil || r.Log.RuleID != liveCloudRuleID {
		t.Fatalf("verified session: %+v", r)
	}
	r = receipt(cli.ExitOK, "order", "verify", path)
	if r.DataPlane != "confirmed" {
		t.Fatalf("order: %+v", r)
	}
	var undo workflow.CloudOrder
	if err := json.Unmarshal(run(cli.ExitOK, "change", "--plan", "--rollback-of", order.Digest), &undo); err != nil {
		t.Fatal(err)
	}
	if undo.Digest == "" || undo.Original != order.Digest || undo.Digest == order.Digest {
		t.Fatal("rollback identity", undo)
	}
	r = receipt(cli.ExitOK, "change", "--apply", undo.Digest, "--confirm", undo.Digest)
	if r.ControlPlane != "confirmed" || api.writes != 2 {
		t.Fatalf("rollback: %+v", r)
	}
	denied, _ := search(cli.ExitFindings, "--no-design")
	if denied.Verdict != "denied" || !slices.Equal(denied.Matches, prior.Matches) {
		t.Fatal("post-rollback query", denied)
	}
	r = receipt(cli.ExitUndecided, "order", "verify", path)
	if r.Status != "rolled_back" || r.DataPlane == "confirmed" || r.ReversedBy != undo.Digest {
		t.Fatalf("old approval retained after rollback: %+v", r)
	}
}
