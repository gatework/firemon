package cli_test

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/firemon/configuration"
	"github.com/gatework/firemon/internal/cli"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/store/archive"
	"github.com/gatework/netops/v2/term"
)

func TestPatrolFlowChangesAndCoverage(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	env := firewallEnvironment(t, firewallFiles(t, "edge", hillstoneConf))
	env["GATEWORK_DATA_HOME"] = t.TempDir()
	layout := bootstrap.Env{App: "firemon", Environ: env, Home: env["HOME"]}
	profile, err := layout.ReadEnvironment(ctx, "lab", "")
	if err != nil || profile == nil {
		t.Fatalf("profile %v", err)
	}
	q := patrol.Query{Module: "firemon", Environment: "lab", Layout: layout, Profile: profile, Now: time.Now().UTC()}
	report, err := cli.ReadPatrol(ctx, q)
	if err != nil || report.Checked != 0 || !slices.Contains(report.Gaps, "snapshot_unavailable") {
		t.Fatalf("empty %+v %v", report, err)
	}
	path := filepath.Join(layout.EnvironmentDir("lab"), "config", "firemon", "patrol.yml")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	const target = "targets:\n  - name: private-probe\n    src: 198.51.100.9\n    dst: 172.16.0.10\n    service: tcp/443\n    expected: allow\n"
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(target)
	d := device.Device{ID: "edge", Name: "edge", Platform: "hillstone", Mgmt: netip.MustParseAddr("192.0.2.1")}
	a := configuration.NewArchive(*profile)
	b, err := os.ReadFile(hillstoneConf)
	if err != nil {
		t.Fatal(err)
	}
	collect := func(at time.Time, raw string) string {
		t.Helper()
		scope := configuration.Scope{Targets: []configuration.Target{{Device: d, TimeZone: "UTC"}}}
		reader := testConfigurationReader(func(_ context.Context, target device.Device, _ cache.Mode) (configuration.Observation, error) {
			obs := archive.Observation{Text: raw, Digest: evidence.DigestString(raw), RecordedAt: at, Receipt: &cache.Receipt{Device: target, Source: cache.SourceCollected, Dimensions: []cache.DimensionReceipt{{Dimension: "configuration", Source: cache.SourceCollected, ObservedAt: at, Status: evidence.StatusComplete}}}}
			return configuration.Observation{TimeBasis: "observation", Observation: obs}, nil
		})
		set, err := configuration.Collect(ctx, a, configuration.CollectionRequest{Scope: scope}, reader)
		if err != nil {
			t.Fatal(err)
		}
		return set.ID
	}
	first := collect(q.Now.Add(-time.Minute*2), string(b))
	last := collect(q.Now.Add(-time.Minute), strings.Replace(string(b), "action permit", "action deny", 1))
	assertFlow := func(r patrol.Report, err error, status, change string) {
		t.Helper()
		for _, i := range r.Items {
			if strings.HasPrefix(i.Rule, "access.") && i.Status == status && i.Change == change && err == nil {
				return
			}
		}
		t.Fatalf("expected flow %s/%s: %+v %v", status, change, r, err)
	}
	report, err = cli.ReadPatrol(ctx, q)
	assertFlow(report, err, "fail", "incomparable")
	if report.After != last || report.Comparable {
		t.Fatalf("unverified pair %+v", report)
	}
	q.Before, q.After = first, last
	report, err = cli.ReadPatrol(ctx, q)
	assertFlow(report, err, "fail", "new")
	q.Before = strings.Repeat("f", 64)
	report, err = cli.ReadPatrol(ctx, q)
	if err != nil || report.Before != "" || report.Comparable || !slices.Contains(report.Gaps, "prior_snapshot_unavailable") {
		t.Fatalf("unverified reference exposed %+v %v", report, err)
	}
	q.Before = first
	q.Scheduled = true
	q.BeforeRound = patrol.Round{Environment: "lab", At: q.Now.Add(-3 * time.Minute), Finished: q.Now.Add(-90 * time.Second), Members: 1, Snapshot: first}
	q.AfterRound = patrol.Round{Environment: "lab", At: q.Now.Add(-80 * time.Second), Finished: q.Now.Add(-30 * time.Second), Members: 1, Snapshot: last}
	report, err = cli.ReadPatrol(ctx, q)
	assertFlow(report, err, "fail", "new")
	q.AfterRound.At = q.Now.Add(-45 * time.Second)
	report, err = cli.ReadPatrol(ctx, q)
	if err != nil || report.Comparable || !slices.Contains(report.Gaps, "invalid_receipt") {
		t.Fatalf("foreign clock accepted %+v %v", report, err)
	}
	q.AfterRound.At = q.Now.Add(-80 * time.Second)
	q.BeforeRound.Members = 2
	report, err = cli.ReadPatrol(ctx, q)
	if err != nil || report.Before != "" || report.After != last || report.Comparable || !slices.Contains(report.Gaps, "invalid_receipt") {
		t.Fatalf("foreign membership accepted %+v %v", report, err)
	}
	q.Scheduled = false
	q.Assistant = true
	report, err = cli.ReadPatrol(ctx, q)
	assertFlow(report, err, "fail", "new")
	data, _ := json.Marshal(report)
	if strings.Contains(string(data), "private-probe") || strings.Contains(string(data), "172.16") || strings.Contains(string(data), "edge") {
		t.Fatalf("exposed targets %s", data)
	}
	code, out, diag := runEnv(t, env, "", "patrol", "--before", first, "--after", last, "--json")
	var page patrol.Page
	if json.Unmarshal(resultJSON(t, "patrol", out), &page) != nil || code != term.ExitStatus("partial") || page.Unknown == 0 || page.Failures != 1 || diag != "" {
		t.Fatalf("CLI %d %s %s", code, out, diag)
	}
	write(strings.Replace(target, "allow", "deny", 1))
	report, err = cli.ReadPatrol(ctx, q)
	assertFlow(report, err, "pass", "resolved")
	write(strings.Replace(target, "tcp/443", "tcp/21", 1))
	report, err = cli.ReadPatrol(ctx, q)
	assertFlow(report, err, "unknown", "incomparable")
	write(target)
	q.Before, q.After = last, first
	report, err = cli.ReadPatrol(ctx, q)
	if err != nil || report.Comparable || !slices.Contains(report.Gaps, "firewall_scope_or_clock_changed") {
		t.Fatalf("reversed %+v %v", report, err)
	}
	q.Now = q.Now.Add(100 * time.Hour)
	report, err = cli.ReadPatrol(ctx, q)
	assertFlow(report, err, "unknown", "incomparable")
	for _, bad := range []string{strings.Replace(target, "tcp/443", "tcp/1-20", 1), strings.Replace(target, "198.51.100.9", "198.51.100.0/24", 1), target + strings.TrimPrefix(target, "targets:\n"), target + "    live: true\n"} {
		write(bad)
		if _, err := cli.ReadPatrol(ctx, q); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestPatrolImportedPolicyNoImplicitComparison(t *testing.T) {
	t.Parallel()
	env, id := importFirewallFiles(t, "edge", hillstoneConf)
	code, out, diag := runEnv(t, env, "", "patrol", "--json")
	var page patrol.Page
	if json.Unmarshal(resultJSON(t, "patrol", out), &page) != nil || code != term.ExitStatus("partial") || len(page.Reports) != 1 || page.Reports[0].After != id || page.Reports[0].Comparable || !page.Reports[0].ObservedAt.IsZero() || !slices.Contains(page.Reports[0].Gaps, "import_time_only") {
		t.Fatalf("import %d %s %s", code, out, diag)
	}
}
