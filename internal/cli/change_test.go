package cli_test

import (
	"cmp"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/planfile"
	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/journal"
)

func TestChangeCLIRequiresReviewedPlanAndOriginalAttempt(t *testing.T) {
	env, id := importFirewallFiles(t, "fixture", hillstoneConf)
	root := t.TempDir()
	settings := filepath.Join(root, "firemon.yml")
	if err := os.WriteFile(settings, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	// An explicitly unsafe credentials file must not prevent offline review.
	secrets := filepath.Join(root, ".env")
	if err := os.WriteFile(secrets, []byte("NC_DEVICE_USERNAME=fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(secrets, 0644); err != nil {
		t.Fatal(err)
	}

	runChange := func(args ...string) (int, string, string) {
		return runEnv(t, env, "", append([]string{"change"}, append(args, "--journal", root, "--json", "--settings", settings)...)...)
	}
	code, out, diag := runChange("--plan", "--snapshot", id, "--select", "fixture", "--src", "10.0.5.0/24", "--dst", "172.16.0.40", "--service", "tcp/8443")
	var issued struct {
		Result struct {
			planfile.Binding
			Digest   evidence.Digest
			Verified bool
		}
	}
	if code != 0 || json.Unmarshal([]byte(out), &issued) != nil || !issued.Result.Verified || !issued.Result.Digest.Valid() || issued.Result.Environment != "lab" || issued.Result.Target.ID != "fixture" || issued.Result.Snapshot != id {
		t.Fatal(code, out, diag)
	}
	resultJSON(t, "change.plan", out)
	ref := string(issued.Result.Digest)
	if code, out, diag = runChange("--show", ref); code != 0 || !strings.Contains(out, ref) {
		t.Fatal(code, out, diag)
	}
	resultJSON(t, "change.show", out)
	if code, out, diag = runEnv(t, env, "", "change", "--show", ref, "--environment", "lab", "--json"); code != 0 || !strings.Contains(out, ref) {
		t.Fatal("lookup in selected environment", code, out, diag)
	}
	// A portable copy of a bound approval must not enter another environment's
	// journal, even when the selection came from the process rather than a flag.
	if _, err := workflow.LoadPlan(t.Context(), root, ref); err == nil {
		t.Fatal("explicit journal wrote a plan into the legacy root")
	}
	stored, err := workflow.LoadPlan(t.Context(), bootstrap.VersionedDir(root), ref)
	if err != nil {
		t.Fatal(err)
	}
	review := filepath.Join(root, "review.json")
	if err := os.WriteFile(review, stored.Document.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	other := maps.Clone(env)
	other["GATEWORK_ENVIRONMENT"] = "other"
	otherJournal := filepath.Join(t.TempDir(), "deploy")
	if code, _, diag := runEnv(t, other, "", "change", "--apply", ref, "--plan-file", review, "--confirm", ref, "--journal", otherJournal); code != 2 {
		t.Fatalf("cross-environment approval: %d %s", code, diag)
	}
	if _, err := os.Stat(otherJournal); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("foreign approval created journal: %v", err)
	}
	for _, args := range [][]string{{"--show"}, {"--show", "--plan", ref}, {"--apply", "--plan", ref, "--confirm", ref}, {"--apply", ref, ref, "--confirm", ref}, {"--apply", ref, "--confirm", "wrong"}, {"--apply", ref, "--confirm", ref, "--host", "192.0.2.2"}, {"--verify", "--execution", "example"}} {
		if code, _, _ = runChange(args...); code != 2 {
			t.Fatalf("%v exit %d", args, code)
		}
	}
	if code, out, diag = runChange("--apply", ref, "--confirm", ref); code == 0 || strings.TrimSpace(diag) != "invalid_config" {
		t.Fatal("invalid credential file allowed", out, diag)
	}
	resultJSON(t, "change.apply", out)
	var applied struct{ Result workflow.AttemptResult }
	if err := json.Unmarshal([]byte(out), &applied); err != nil || applied.Result.ID == "" || applied.Result.Status != "incomplete" {
		t.Fatal(out, diag, err)
	}
	if code, out, diag = runChange("--show", applied.Result.ID); code != 0 || !strings.Contains(out, ref) {
		t.Fatal(code, out, diag)
	}
	if code, out, diag = runChange("--verify", applied.Result.ID); code == 0 {
		t.Fatal("unexpected device access", out, diag)
	}
	resultJSON(t, "change.verify", out)
	var verified struct{ Result workflow.AttemptResult }
	if err := json.Unmarshal([]byte(out), &verified); err != nil || verified.Result.Source != applied.Result.ID || verified.Result.ID == applied.Result.ID {
		t.Fatal(out, diag, err)
	}
	if code, out, diag = runChange("--show", verified.Result.ID); code != 0 || !strings.Contains(out, applied.Result.ID) {
		t.Fatal(code, out, diag)
	}
}

func TestChangeImportsExactPortableApproval(t *testing.T) {
	t.Parallel()
	env, id := importFirewallFiles(t, "edge", paloaltoConf)
	root, export := t.TempDir(), t.TempDir()
	code, out, diag := runEnv(t, env, "", "block", "--snapshot", id, "--select", "edge", "--dst", "172.16.0.40", "--service", "app:ssh", "--plan-out", export, "--json")
	paths, err := filepath.Glob(filepath.Join(export, "*.json"))
	if err != nil || code != 3 || len(paths) != 1 {
		t.Fatal(code, out, diag, err)
	}
	raw, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	doc, err := planfile.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (int, string, string) {
		return runEnv(t, env, "", append([]string{"change"}, append(args, "--journal", root, "--json")...)...)
	}
	ref := string(doc.Digest())
	code, out, diag = run("--plan", "--snapshot", id, "--select", "edge", "--plan-file", paths[0])
	var r struct {
		Result struct {
			Digest   string
			Script   change.Script
			Snapshot string
		}
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil || code != 0 || r.Result.Digest != ref || r.Result.Snapshot != id || !slices.Equal(r.Result.Script.Commands, doc.Script().Commands) || !slices.Equal(r.Result.Script.Rollback, doc.Script().Rollback) {
		t.Fatal(code, out, diag, err)
	}
	for _, args := range [][]string{
		{"--plan", "--snapshot", id, "--select", "edge", "--plan-file", paths[0], "--src", "any"},
		{"--apply", paths[0]},
		{"--apply", ref, "--confirm", ref[:12]},
		{"--apply", paths[0], "--confirm", strings.ToUpper(ref)},
		{"--apply", paths[0], "--confirm", string(evidence.DigestString("other"))},
		{"--apply", string(evidence.DigestString("other")), "--plan-file", paths[0], "--confirm", ref},
		{"--apply", ref, "--plan-file", paths[0], "--confirm", ref, "--host", "192.0.2.55"},
	} {
		if code, _, diag = run(args...); code != 2 {
			t.Fatal(args, code, diag)
		}
	}
	var envelope change.Envelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.Script.Rollback[0].Text += " changed"
	bad, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(export, "changed.json")
	if err := os.WriteFile(file, bad, 0600); err != nil {
		t.Fatal(err)
	}
	if code, _, diag = run("--apply", ref, "--plan-file", file, "--confirm", ref); code != 2 {
		t.Fatal(code, diag)
	}
	entries, err := os.ReadDir(filepath.Join(bootstrap.VersionedDir(root), "attempts"))
	if !errors.Is(err, os.ErrNotExist) || len(entries) != 0 {
		t.Fatal("unapproved input created an attempt", entries, err)
	}
}

// Invalid arguments are rejected before reading settings or creating the private journal.
func TestChangeActionsRejectConflictsBeforeSettings(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	badSettings, journal := filepath.Join(root, "missing-settings"), filepath.Join(root, "unused-journal")
	id := string(evidence.DigestString("approval"))
	for _, flags := range [][]string{
		{}, {"--plan=false"}, {"show", id}, {"--show="}, {"--show", "  "}, {"--show", "--plan"}, {"--show", "--apply"},
		{"--show", id, "--verify", strings.Repeat("a", 32)}, {"--show", id, "--confirm", id},
		{"--show", id, "--src", "any"}, {"--show", id, "--host", "192.0.2.4"},
		{"--plan", "--plan-file", "review.json", "--dst", "any"}, {"--plan", "--port", "22"},
		{"--show", id, "--cloud-target", "internet-in"}, {"--plan", "--rollback-of", "short"},
		{"--plan", "--script", "edited.fw"}, {"--verify", strings.Repeat("a", 32), "--cloud-snapshot", "cloud.json"},
		{"--apply", id, "--confirm", id, "--snapshot", id}, {"--apply", "review.json", "--confirm", id},
		{"--apply", id, "--confirm", strings.ToUpper(id)}, {"--verify", id[1:]},
		{"--verify", strings.Repeat("a", 32), "--plan-file", "review.json"},
	} {
		args := append([]string{"change", "--journal", journal, "--settings", badSettings}, flags...)
		code, out, diag := run(t, "", args...)
		if code != 2 || out != "" || strings.Contains(diag, badSettings) || diag == "" {
			t.Errorf("%v: exit %d, stdout %q diagnostic %q", flags, code, out, diag)
		}
	}
	if _, err := os.Stat(journal); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid action created journal: %v", err)
	}
}

func TestChangeShowPhysicalRecovery(t *testing.T) {
	t.Parallel()
	env, snapshot := importFirewallFiles(t, "edge", hillstoneConf)
	root := t.TempDir()
	code, out, diag := runEnv(t, env, "", "change", "--plan", "--snapshot", snapshot,
		"--select", "id=edge", "--src", "10.0.5.1", "--dst", "172.16.0.40", "--service", "tcp/8443", "--journal", root, "--json")
	var plan struct{ Digest string }
	if code != 0 || json.Unmarshal(resultJSON(t, "change.plan", out), &plan) != nil || plan.Digest == "" {
		t.Fatal(code, diag)
	}
	at := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	persisted := apply.Record{Observed: evidence.Digest(strings.Repeat("d", 64)), Status: apply.StatusVerified}
	pending := 1
	rec := apply.Record{Commands: []string{"configure", "next\r\nline", "exit"}, Acked: 1, Pending: &pending}
	for _, tc := range []struct {
		name         string
		receipt      deploy.Receipt
		want, absent []string
	}{
		{"partial", deploy.Receipt{Record: rec, Writes: deploy.Partial}, []string{"已记录完成 1/3", "待核对第 2 条命令", "回退范围", "change --verify"}, []string{"next\r\nline"}},
		{"batch", deploy.Receipt{Record: rec, CandidateBatch: true, Writes: deploy.Unconfirmed, Persistence: deploy.Unconfirmed}, []string{"作业的最终状态", "change --verify"}, []string{"1/3", "待核对第"}},
		{"publication", deploy.Receipt{Record: persisted, ObservedAt: at, Writes: deploy.Confirmed, Readback: deploy.Confirmed, Persistence: deploy.Confirmed, Snapshot: deploy.Failed}, []string{"change --verify", at.Format(time.RFC3339), string(persisted.Observed)}, []string{"回退范围", "待核对第"}},
		{"previous", deploy.Receipt{Previous: true, Origin: strings.Repeat("a", 32), Record: rec, Writes: deploy.Partial}, []string{"change --verify"}, nil},
		{"historical", deploy.Receipt{Previous: true, Record: rec, Writes: deploy.Partial}, []string{"1/3"}, []string{"change --verify"}},
		{"precheck", deploy.Receipt{}, []string{"未取得设备执行回执"}, []string{"回退范围", "change --verify"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			st, err := store.Open(bootstrap.VersionedDir(root))
			if err != nil {
				t.Fatal(err)
			}
			at, err := journal.StartAttempt(t.Context(), st.Root(), plan.Digest)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = at.Close() })
			r := workflow.AttemptResult{Receipt: tc.receipt, ID: at.ID, Plan: plan.Digest, Operation: "apply", Status: "incomplete"}
			if _, err := st.WriteJSON(t.Context(), filepath.Join("attempts", at.ID, "result.json"), r); err != nil {
				t.Fatal(err)
			}
			code, out, diag := runEnv(t, env, "", "change", "--show", at.ID, "--journal", root)
			if code != 0 {
				t.Fatal(code, diag)
			}
			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Errorf("missing %q in %s", want, out)
				}
			}
			for _, bad := range tc.absent {
				if strings.Contains(out, bad) {
					t.Errorf("unexpected %q in %s", bad, out)
				}
			}
			if strings.Contains(out, "change --verify") && !strings.Contains(out, "change --verify "+cmp.Or(tc.receipt.Origin, at.ID)+" --journal '"+root+"'") {
				t.Errorf("verification lost its original execution or journal: %s", out)
			}
		})
	}
}
