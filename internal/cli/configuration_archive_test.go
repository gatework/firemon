package cli_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/firemon/configuration"
	"github.com/gatework/firemon/internal/cli"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/archive"
	"github.com/gatework/netops/v2/store/snapshot"
)

type testConfigurationReader func(context.Context, device.Device, cache.Mode) (configuration.Observation, error)

func (f testConfigurationReader) Read(ctx context.Context, target device.Device, mode cache.Mode) (configuration.Observation, error) {
	return f(ctx, target, mode)
}

func TestFleetCommandsReportUnconfirmedHA(t *testing.T) {
	t.Parallel()
	env := firewallEnvironment(t, firewallFiles(t, "backup", hillstoneConf))
	env["GATEWORK_DATA_HOME"] = t.TempDir()
	at := time.Date(2026, time.November, 17, 9, 0, 0, 0, time.UTC)
	backup := device.Device{ID: "backup", Name: "backup", Platform: "hillstone", Mgmt: netip.MustParseAddr("192.0.2.1")}
	active := device.Device{ID: "active", Name: "active", Platform: "hillstone", Mgmt: netip.MustParseAddr("192.0.2.2")}
	a := configuration.Archive{Environment: "lab", CacheDir: filepath.Join(bootstrap.VersionedDir(env["GATEWORK_DATA_HOME"]), "environments", "lab", "cache"), Now: func() time.Time { return at }}
	scope := configuration.Scope{Targets: []configuration.Target{
		{Device: active, Topology: yamlfile.Firewall{Name: "active", Cluster: "site", Role: "active"}},
		{Device: backup, Topology: yamlfile.Firewall{Name: "backup", Cluster: "site", Role: "backup"}},
	}}
	reader := testConfigurationReader(func(_ context.Context, target device.Device, _ cache.Mode) (configuration.Observation, error) {
		if target.ID == active.ID {
			return configuration.Observation{}, errors.New("configuration unavailable")
		}
		const raw = "hostname backup\n"
		obs := archive.Observation{
			Text: raw, Digest: evidence.DigestString(raw), RecordedAt: at,
			Receipt: &cache.Receipt{Device: target, Source: cache.SourceCollected,
				Dimensions: []cache.DimensionReceipt{{Dimension: "configuration", Source: cache.SourceCollected, ObservedAt: at, Status: evidence.StatusComplete}}},
		}
		return configuration.Observation{TimeBasis: "observation", HA: inventory.HAObservation{Role: firemon.HARoleStandby, ObservedAt: at}, Observation: obs}, nil
	})
	set, err := configuration.Collect(t.Context(), a, configuration.CollectionRequest{Scope: scope}, reader)
	if err != nil {
		t.Fatal(err)
	}
	code, out, diag := runEnv(t, env, "", "block", "--snapshot", set.ID, "--dst", "198.51.100.22", "--json")
	var rows []struct{ Cluster, Disposition, Artifact string }
	if code != cli.ExitUndecided || json.Unmarshal(resultJSON(t, "block", out), &rows) != nil || len(rows) != 1 ||
		rows[0].Cluster != "site" || rows[0].Disposition != "review" || rows[0].Artifact != "" {
		t.Errorf("block omitted an unevaluated cluster: %d %s %s", code, out, diag)
	}
	code, out, diag = runEnv(t, env, "", "config", "--ip", "198.51.100.22", "--snapshot", set.ID, "--json")
	if code != cli.ExitUndecided || !hasField(t, out, "reason", "unconfirmed_ha_role") {
		t.Errorf("usage omitted an unevaluated cluster: %d %s %s", code, out, diag)
	}
}

func TestBlockReportsMissingStandaloneConfiguration(t *testing.T) {
	t.Parallel()
	src := observedBackup(t, firewallFiles(t, "checked", hillstoneConf, "missing", hillstoneConf), fixtureObservationTime())
	env := firewallEnvironment(t, src)
	env["GATEWORK_DATA_HOME"] = t.TempDir()
	importSnapshot(t, env, src, "--select", "id=checked")
	code, out, diag := runEnv(t, env, "", "block", "--environment", "lab", "--offline", "--dst", "198.51.100.22", "--json")
	var rows []struct {
		Cluster, Disposition, Artifact string
		Gap                            *inventory.CoverageGap `json:"coverage_gap"`
	}
	if code != cli.ExitUndecided || json.Unmarshal(resultJSON(t, "block", out), &rows) != nil || len(rows) != 2 ||
		rows[1].Cluster != "missing" || rows[1].Disposition != "review" || rows[1].Artifact != "" || rows[1].Gap == nil {
		t.Errorf("block omitted a missing standby-free device: %d %s %s", code, out, diag)
	}
}

func TestLegacySnapshotReportsContextGapAndRetainsMemberDecisions(t *testing.T) {
	t.Parallel()
	src := firewallFiles(t, "edge", hillstoneConf)
	env := firewallEnvironment(t, src)
	env["GATEWORK_DATA_HOME"] = t.TempDir()
	roster, _ := device.New([]device.Device{{ID: "edge", Name: "edge", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "hillstone"}})
	cacheDir := filepath.Join(bootstrap.VersionedDir(env["GATEWORK_DATA_HOME"]), "environments", "lab", "cache")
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
	var result struct {
		Firewalls []struct{ Devices []inventory.Device }
	}
	if code != cli.ExitFindings || !strings.Contains(out, `"tcp/8443"`) ||
		json.Unmarshal(resultJSON(t, "search", out), &result) != nil || len(result.Firewalls) != 1 {
		t.Fatalf("historical search %d %s %s", code, diag, out)
	}
	members := result.Firewalls[0].Devices
	if len(members) != 2 || members[0].Name != "East" || !members[0].Evaluated ||
		members[1].Name != "West" || members[1].Evaluated || members[1].DeclaredRole != inventory.RoleBackup {
		t.Fatalf("historical HA roster %+v", members)
	}
	code, out, diag = runEnv(t, env, "", "snapshot", "show", id, "--json")
	if code != cli.ExitOK || !strings.Contains(out, `"model_version"`) || !hasField(t, out, "origin", "import") {
		t.Fatalf("historical manifest %d %s %s", code, diag, out)
	}
}
