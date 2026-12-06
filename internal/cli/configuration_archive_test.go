package cli_test

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/firemon/internal/cli"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/store/snapshot"
)

func TestLegacySnapshotReportsContextGapAndRetainsMemberDecisions(t *testing.T) {
	t.Parallel()
	src := firewallFiles(t, "edge", hillstoneConf)
	env := firewallEnvironment(t, src)
	env["GATEWORK_DATA_HOME"] = t.TempDir()
	roster, _ := device.New([]device.Device{{ID: "edge", Name: "edge", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "hillstone"}})
	cacheDir := filepath.Join(env["GATEWORK_DATA_HOME"], "environments", "lab", "cache")
	_, set, err := snapshot.ImportSet(t.Context(), cacheDir, "lab", roster, src, false)
	if err != nil {
		t.Fatal(err)
	}
	code, out, diag := runEnv(t, env, "", "search", "--snapshot", set.ID, "--src", "198.51.100.9", "--dst", "172.16.0.10", "--service", "443",
		"--from-zone", "untrust", "--to-zone", "dmz", "--no-design", "--json")
	var doc struct {
		Result struct {
			Verdict   string
			Gaps      []struct{ Reason string } `json:"coverage_gaps"`
			Missing   []string                  `json:"missing_configurations"`
			Issue     struct{ Reason string }   `json:"review_issue"`
			Firewalls []struct {
				Rules []struct {
					ID string `json:"rule_id"`
				}
			}
		}
	}
	if code != cli.ExitUndecided || json.Unmarshal([]byte(out), &doc) != nil {
		t.Fatalf("historical assessment %d %s", code, diag)
	}
	r := doc.Result
	if r.Verdict != "indeterminate" || len(r.Gaps) != 1 || r.Gaps[0].Reason != "historical_context_unavailable" || len(r.Missing) != 0 ||
		r.Issue.Reason != "incomplete_evidence" || len(r.Firewalls) != 1 || len(r.Firewalls[0].Rules) != 1 || r.Firewalls[0].Rules[0].ID != "1" {
		t.Fatalf("verdict %s, gaps %v, missing %v, issue %v, members %d", r.Verdict, r.Gaps, r.Missing, r.Issue, len(r.Firewalls))
	}
}

func TestHistoricalSearchUsesSealedHAAndBookWithoutSourceInventory(t *testing.T) {
	t.Parallel()
	src := firewallFiles(t, "A", hillstoneConf, "B", hillstoneConf)
	env := firewallEnvironment(t, src)
	path := filepath.Join(t.TempDir(), "firemon.yml")
	book := filepath.Join(t.TempDir(), "book.json")
	if err := os.WriteFile(book, []byte(`{"TICKET":["tcp/8443"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	env["FIREMON_CONFIG"] = path
	original := "timezone: Asia/Shanghai\nfirewalls:\n  - {name: East, host: 192.0.2.1, cluster: pair, role: active}\n  - {name: West, host: 192.0.2.2, cluster: pair, role: backup}\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, diag := runEnv(t, env, "", "cache", "import", src, "--predefined-service", book, "--json")
	var doc struct{ Result struct{ Snapshot string } }
	if code != cli.ExitOK || json.Unmarshal([]byte(out), &doc) != nil || doc.Result.Snapshot == "" {
		t.Fatalf("import %d %s", code, diag)
	}
	id := doc.Result.Snapshot
	if err := os.Remove(book); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(src); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(env["HOME"], ".gatework", "environments", "lab-devices.yml")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("timezone: UTC\ntopology: gone.yml\n"), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, diag = runEnv(t, env, "", "search", "--snapshot", id, "--from-zone", "untrust", "--to-zone", "dmz", "--src", "198.51.100.9", "--dst", "172.16.0.10", "--service", "TICKET", "--no-design", "--json")
	if code != cli.ExitNotAllowed || !strings.Contains(out, `"tcp/8443"`) || !strings.Contains(out, `"East"`) || strings.Contains(out, `"West"`) {
		t.Fatalf("historical search %d %s %s", code, diag, out)
	}
	code, out, diag = runEnv(t, env, "", "snapshot", "show", id, "--json")
	if code != cli.ExitOK || !strings.Contains(out, `"model_version"`) || !strings.Contains(out, `"origin": "import"`) {
		t.Fatalf("historical manifest %d %s %s", code, diag, out)
	}
}
