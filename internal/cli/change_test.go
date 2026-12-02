package cli_test

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/planfile"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/evidence"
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
	// A portable copy of a bound approval must not enter another environment's
	// journal, even when the selection came from the process rather than a flag.
	stored, err := workflow.LoadPlan(t.Context(), root, ref)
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
	if code, out, diag = runChange("--apply", ref, "--confirm", ref); code == 0 || !strings.Contains(diag, ".env") {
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
	entries, err := os.ReadDir(filepath.Join(root, "attempts"))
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
