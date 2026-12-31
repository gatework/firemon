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
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/store/archive"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/term"
)

func TestPatrolFlowChangesAndCoverage(t *testing.T) {
	// The subtests deliberately share one ordered archive and one target file.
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
	t.Run("equal counts conceal changed rules", func(t *testing.T) {
		// A and B are present in both snapshots. Only A lacked logging
		// before the change, only B afterwards.
		prefix, _, _ := strings.Cut(string(b), "rule id 10")
		web := "rule id 11\n  action permit\n  src-zone \"untrust\"\n  dst-zone \"dmz\"\n  src-addr \"Any\"\n  dst-addr \"web-servers\"\n  service \"HTTPS\"\n"
		http := strings.NewReplacer("id 11", "id 12", "HTTPS", "HTTP").Replace(web)
		logged, unlogged := "  log session-end\nexit\n", "exit\n"
		pair := q
		pair.Before = collect(q.Now.Add(-4*time.Minute), prefix+web+unlogged+http+logged)
		pair.After = collect(q.Now.Add(-3*time.Minute), prefix+web+logged+http+unlogged)
		out, err := cli.ReadPatrol(ctx, pair)
		if err != nil || !out.Comparable {
			t.Fatalf("pair: %v %+v", err, out)
		}
		var changes []string
		for _, item := range out.Items {
			if item.Rule == "policy.unlogged" {
				changes = append(changes, item.Change)
			}
		}
		if !slices.Contains(changes, "new") || !slices.Contains(changes, "resolved") {
			t.Fatalf("rule replacements hidden: %+v", out.Items)
		}
	})
	t.Run("strict flow scope", func(t *testing.T) {
		defer write(target)
		write(target + "    vr: trust-vr\n    from_zone: untrust\n    to_zone: dmz\n    at: '2026-01-01T09:00:00Z'\n")
		if _, err := cli.ReadPatrol(ctx, q); err != nil {
			t.Fatal(err)
		}
	})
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
	t.Run("review carries original schedule clock", func(t *testing.T) {
		review := func(flags ...string) patrol.ReviewItem {
			t.Helper()
			args := []string{"review", "--rule", "access.allow", "--before", first, "--after", last, "--json"}
			_, stdout, stderr := runEnv(t, env, "", append(args, flags...)...)
			var page patrol.ReviewPage
			if err := json.Unmarshal(resultJSON(t, "review", stdout), &page); err != nil || len(page.Items) != 1 || stderr != "" {
				t.Fatalf("review: %+v %v %s", page, err, stderr)
			}
			return page.Items[0]
		}
		original := review()
		if original.EvaluatedAt.IsZero() || original.Basis == "" || original.DecisionMode != "current_conditions" {
			t.Fatal(original)
		}
		fixed := review("--subject-key", original.SubjectKey, "--basis", original.Basis)
		if fixed.DecisionMode != "matched_conditions" || !fixed.EvaluatedAt.Equal(original.EvaluatedAt) || fixed.Configuration.Status != "fail" || fixed.Service.Status != "not_verified" {
			t.Fatal(fixed)
		}
	})
	q.Before = strings.Repeat("f", 64)
	report, err = cli.ReadPatrol(ctx, q)
	if err != nil || report.Before != "" || report.Comparable || !slices.Contains(report.Gaps, "prior_snapshot_unavailable") {
		t.Fatalf("unverified reference exposed %+v %v", report, err)
	}
	q.Before = first
	q.Scheduled = true
	root := t.TempDir()
	q.BeforeRound = confirmedFirewallRound(ctx, t, root, d, first, q.Now.Add(-2*time.Minute), string(b))
	q.AfterRound = confirmedFirewallRound(ctx, t, root, d, last, q.Now.Add(-time.Minute), strings.Replace(string(b), "action permit", "action deny", 1))
	report, err = cli.ReadPatrol(ctx, q)
	assertFlow(report, err, "fail", "new")
	t.Run("same count and clock but different member", func(t *testing.T) {
		other := d
		other.ID = "unrelated"
		for _, prior := range []bool{false, true} {
			pair := q
			if prior {
				pair.BeforeRound = confirmedFirewallRound(ctx, t, root, other, first, q.Now.Add(-2*time.Minute), string(b))
			} else {
				pair.AfterRound = confirmedFirewallRound(ctx, t, root, other, last, q.Now.Add(-time.Minute), string(b))
			}
			result, e := cli.ReadPatrol(ctx, pair)
			if e != nil || result.Comparable || result.Before != "" || !slices.Contains(result.Gaps, "invalid_receipt") ||
				prior && result.After != last || !prior && (result.Checked != 0 || len(result.Items) != 0) {
				t.Fatalf("unrelated membership (prior=%t): %+v %v", prior, result, e)
			}
		}
	})
	t.Run("single receipt still binds current snapshot", func(t *testing.T) {
		single := q
		single.Scheduled = false
		single.Before, single.BeforeRound = "", patrol.Round{}
		result, e := cli.ReadPatrol(ctx, single)
		assertFlow(result, e, "fail", "incomparable")
		single.AfterRound.Snapshot = first
		result, e = cli.ReadPatrol(ctx, single)
		if e != nil || result.Checked > 0 || len(result.Items) != 0 || !slices.Contains(result.Gaps, "invalid_receipt") {
			t.Fatalf("accepted unrelated physical snapshot: %+v %v", result, e)
		}
	})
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
	q.BeforeRound, q.AfterRound = patrol.Round{}, patrol.Round{}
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

// Exercise the actual receipt writer so changes to its coverage encoding cannot
// silently make every valid scheduled snapshot unavailable.
func confirmedFirewallRound(ctx context.Context, t *testing.T, root string, d device.Device, snapshot string, at time.Time, body string) patrol.Round {
	t.Helper()
	output := capture.Output{Command: "running-config", RecordedAt: at, Raw: body}
	cmd := cache.CommandReceipt{Command: output.Command, ObservedAt: at, Source: cache.SourceCollected, Digest: output.Digest()}
	dim := cache.DimensionReceipt{Dimension: "configuration", Status: evidence.StatusComplete, Source: cmd.Source, ObservedAt: at, Commands: []cache.CommandReceipt{cmd}}
	receipt := cache.Receipt{Device: d, Stored: true, Source: cmd.Source, Dimensions: []cache.DimensionReceipt{dim}}
	member, err := environment.AttestedMember(receipt, capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{output}})
	if err != nil {
		t.Fatal(err)
	}
	c := environment.NewCollection("firemon", at.Add(-20*time.Second))
	c.Finished, c.Devices = at.Add(30*time.Second), []environment.Member{member}
	const env = "lab"
	if err = environment.Publish(ctx, root, env, c); err != nil {
		t.Fatal(err)
	}
	path, err := environment.Path(root, env)
	if err != nil {
		t.Fatal(err)
	}
	r := patrol.Round{Environment: env, Job: "firemon.running_config", At: c.Started, Finished: c.Finished, Collection: c.ID, Snapshot: snapshot, State: "completed"}
	if err = r.Confirm(ctx, path); err != nil || r.State != "completed" || r.Members != 1 {
		t.Fatalf("confirmation %+v %v", r, err)
	}
	return r
}
