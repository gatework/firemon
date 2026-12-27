package cli_test

import (
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/gatework/firemon/health"
	"github.com/gatework/firemon/internal/cli"
	"github.com/gatework/firemon/inventory"
)

type healthScopeReport struct {
	Summary struct {
		Members int `json:"physical_members"`
		Targets int `json:"evaluated_targets"`
		Rules   int `json:"rules"`
	} `json:"summary"`
	Devices []struct {
		health.Device
		MemberCount int              `json:"member_count"`
		Evaluated   inventory.Device `json:"evaluated_member"`
	} `json:"devices"`
	Priorities []struct {
		health.Priority
		Next string `json:"next_command"`
	} `json:"priorities"`
}

func TestHealthOfflineSources(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	book := filepath.Join(dir, "operator's services.json")
	if err := os.WriteFile(book, []byte(`{"TEST":["tcp/31415"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	common := []string{"--no-settings", "--predefined-service", book, "--timezone", "UTC"}
	conf, err := os.ReadFile(hillstoneConf)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"LAB-FW01-192.0.2.1.txt", "LAB-FW02-192.0.2.2.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), append(conf, []byte("\nha cluster 1\n")...), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env, id := importFirewallDir(t, observedBackup(t, dir, fixtureObservationTime()), "--predefined-service", book, "--timezone", "UTC")
	badDefault := maps.Clone(env)
	badDefault["FIREMON_TOPOLOGY"] = filepath.Join(dir, "absent.yaml")
	var baseline health.Device
	for _, tc := range []struct {
		source []string
		fleet  bool
		want   string
	}{
		{[]string{"--device-config", hillstoneConf}, false, "--device-config '" + hillstoneConf + "'"},
		{[]string{"--offline", "--environment", "lab", "--host", "192.0.2.1", "--select", "id=LAB-FW01", "--exclude", "id=LAB-FW02"}, false, "--host '192.0.2.1'"},
		{[]string{"--snapshot", id, "--environment", "lab", "--host", "192.0.2.1", "--select", "id=LAB-FW01", "--exclude", "id=LAB-FW02"}, false, "--snapshot '" + id + "'"},
		{[]string{"--snapshot", id, "--environment", "lab", "--cluster", "LAB"}, true, "--cluster 'LAB'"},
	} {
		settings, members := badDefault, 1
		if tc.fleet {
			settings, members = env, 2
		}
		args := append([]string{"health", "--json"}, tc.source...)
		code, out, msg := runEnv(t, settings, "", append(args, common...)...)
		var r healthScopeReport
		if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "health", out), &r) != nil || len(r.Devices) != 1 || len(r.Priorities) != 1 {
			t.Fatalf("%s: exit %d: %s%s", tc.source[0], code, out, msg)
		}
		d := r.Devices[0]
		if r.Summary.Members != members || r.Summary.Targets != 1 || r.Summary.Rules != 5 || d.MemberCount != members ||
			!d.Evaluated.Evaluated || d.Evaluated.Evidence.Fingerprint == "" {
			t.Errorf("%s: summary %+v, evaluated %+v", tc.source[0], r.Summary, d)
		}
		next := r.Priorities[0].Next
		for _, want := range []string{"firemon audit --candidates", tc.source[0], tc.want, "--no-settings", "--timezone 'UTC'", `operator'\''s services.json'`, "--predefined-service"} {
			if !strings.Contains(next, want) {
				t.Errorf("%s: follow-up missing %q: %s", tc.source[0], want, next)
			}
		}
		if slices.Contains(tc.source, "--host") {
			for _, want := range []string{"--select 'id=LAB-FW01'", "--exclude 'id=LAB-FW02'", "--offline"} {
				if !strings.Contains(next, want) {
					t.Errorf("physical follow-up lost %s: %s", want, next)
				}
			}
			if code, _, msg := runEnv(t, settings, "", followupArgs(t, next)...); code != cli.ExitOK {
				t.Errorf("physical follow-up cannot reopen its source: exit %d %s", code, msg)
			}
			if strings.Count(next, "--vendor") != 1 {
				t.Errorf("vendor selection: %s", next)
			}
		}
		if strings.Contains(next, "--cluster") != tc.fleet || strings.Contains(next, "--inventory") || tc.source[0] == "--snapshot" && !strings.Contains(next, id) {
			t.Errorf("%s: wrong source in %s", tc.source[0], next)
		}
		if baseline.Cluster == "" {
			baseline = d.Device
		} else if !cmp.Equal(d.Counts, baseline.Counts) || !cmp.Equal(d.Score, baseline.Score) {
			t.Errorf("%s: scoring changed for identical policy", tc.source[0])
		}
	}
	roster := filepath.Join(dir, "fleet.yml")
	const inventory = `firewalls:
  - name: LAB-FW01
    cluster: 'LAB, "West"'
    host: 192.0.2.1
  - name: LAB-FW02
    cluster: 'lab, "WEST"'
    host: 192.0.2.2
`
	if err := os.WriteFile(roster, []byte(inventory), 0o600); err != nil {
		t.Fatal(err)
	}
	rosterID := importSnapshot(t, env, dir, "--topology", roster, "--predefined-service", book, "--timezone", "UTC")
	fleet := []string{"health", "--snapshot", rosterID, "--json"}
	code, out, diag := runEnv(t, env, "", fleet...)
	var report healthScopeReport
	if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "health", out), &report) != nil || len(report.Priorities) != 2 {
		t.Fatalf("cluster selection: exit %d, %s%s", code, out, diag)
	}
	for _, pr := range report.Priorities {
		replay := followupArgs(t, pr.Next)
		if !slices.Contains(replay, "-v") {
			t.Fatalf("expected a read-only convergence report, got %v", replay)
		}
		code, out, diag = runEnv(t, env, "", append(replay, "--json")...)
		var reviews []struct{ Cluster string }
		if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "converge", out), &reviews) != nil || len(reviews) != 1 || reviews[0].Cluster != pr.Cluster {
			t.Fatalf("follow-up did not select %q: exit %d, %s%s", pr.Cluster, code, out, diag)
		}
	}
	code, out, diag = runEnv(t, env, "", append(fleet, "--cluster", `"LaB, ""WeSt"""`)...)
	if code != cli.ExitUsage || !invalidMachineInput(out, diag) {
		t.Fatalf("ambiguous cluster: exit %d, %s%s", code, out, diag)
	}
}

func TestConflictingReviewSources(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env, id := importFirewallFiles(t, "edge", hillstoneConf)
	for _, tc := range []struct {
		args []string
		flag string
	}{
		{[]string{"health", "--snapshot", id, "--live"}, "--snapshot"},
		{[]string{"parse", "--device-config", hillstoneConf, "--snapshot", id}, "--snapshot"},
		{[]string{"health", "--offline", "--live"}, "offline"},
		{[]string{"health", "--snapshot", id, "--host", "192.0.2.1", "--cluster", "missing"}, "--cluster"},
		{[]string{"converge", "--snapshot", id, "--host", "192.0.2.1", "--cluster", "missing"}, "--cluster"},
		{[]string{"health", "--backup-dir", dir}, "--backup-dir"},
		{[]string{"converge", "--snapshot-name", "edge"}, "--snapshot-name"},
	} {
		code, out, diag := runEnv(t, env, "", tc.args...)
		if code != cli.ExitUsage || out != "" || !strings.Contains(diag, tc.flag) {
			t.Errorf("%v: exit %d, %q, %q", tc.args, code, out, diag)
		}
	}
}

func TestHealthShadowedRuleNeedsReview(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "shadow.conf")
	var config strings.Builder
	for _, rule := range []struct{ name, action string }{{"block", "deny"}, {"hidden", "allow"}} {
		for _, field := range []string{"from any", "to any", "source any", "destination any", "application any", "service any", "log-end yes", "action " + rule.action} {
			config.WriteString("set rulebase security rules " + rule.name + " " + field + "\n")
		}
	}
	if err := os.WriteFile(path, []byte(config.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	env, id := importFirewallFiles(t, "shadow", path)
	code, out, diag := runEnv(t, env, "", "health", "--snapshot", id, "--json")
	var report healthScopeReport
	if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "health", out), &report) != nil || len(report.Priorities) != 1 {
		t.Fatalf("health: %d %s%s", code, out, diag)
	}
	next := followupArgs(t, report.Priorities[0].Next)
	if slices.Contains(next, "--plan") || slices.Contains(next, "--output") || !slices.Contains(next, "-v") {
		t.Fatalf("expected a read-only policy review: %v", next)
	}
	code, out, diag = runEnv(t, env, "", next...)
	for _, want := range []string{"需人工复核 1 项（被覆盖 1）", "策略 hidden", "被策略 block 覆盖"} {
		if code != cli.ExitOK || !strings.Contains(out, want) {
			t.Errorf("follow-up missing %q: %d %s%s", want, code, out, diag)
		}
	}
	code, out, diag = run(t, "", "audit", fixtureDeviceConfig, hillstoneConf)
	for _, want := range []string{"策略 7", "地址组 all-internal", "服务 DNS_EXT"} {
		if code != cli.ExitOK || !strings.Contains(out, want) {
			t.Errorf("audit missing %q: %d %s%s", want, code, out, diag)
		}
	}
}

func TestHealthUnreadableFollowup(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	config := filepath.Join(dir, "edge-192.0.2.5.txt")
	book := filepath.Join(dir, "service'book.json")
	settings := filepath.Join(dir, "settings.yml")
	roster := filepath.Join(dir, "roster.yml")
	for name, content := range map[string]string{
		config: `set deviceconfig system hostname lab-fw
set rulebase security rules incomplete-address from any
set rulebase security rules incomplete-address to any
set rulebase security rules incomplete-address source unknown-address
set rulebase security rules incomplete-address destination any
set rulebase security rules incomplete-address application any
set rulebase security rules incomplete-address service any
set rulebase security rules incomplete-address action deny
`,
		book:     `{"LAB":["tcp/8043"]}`,
		settings: "timezone: UTC\n",
		roster:   "firewalls:\n  - name: edge\n",
	} {
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env, id := importFirewallDir(t, observedBackup(t, dir, fixtureObservationTime()), "--predefined-service", book, "--timezone", "UTC", "--topology", roster)
	env["FIREMON_CONFIG"] = settings
	for _, source := range [][]string{{"--snapshot", id, "--environment", "lab"}, {"--offline", "--environment", "lab", "--topology", roster}} {
		args := append([]string{"health", "--predefined-service", book}, source...)
		code, out, diag := runEnv(t, env, "", append(args, "--json")...)
		var report healthScopeReport
		if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "health", out), &report) != nil || len(report.Priorities) != 1 || len(report.Devices) != 1 ||
			report.Priorities[0].Worst.Factor != health.FactorUnreadable {
			t.Fatalf("%s: exit %d, %s%s", source[0], code, out, diag)
		}
		next := report.Priorities[0].Next
		replay := followupArgs(t, next)
		want := []string{"config", "--inspect", "--settings", settings, "--timezone", "UTC", "--predefined-service", book, "--environment", "lab", "--offline"}
		if source[0] == "--snapshot" {
			want = append(want, "--snapshot", id)
		}
		want = append(want, "--host", "192.0.2.5", "-v")
		if diff := cmp.Diff(want, replay); diff != "" {
			t.Errorf("follow-up arguments (-want +got):\n%s", diff)
		}
		code, out, diag = runEnv(t, env, "", append(replay, "--json")...)
		var parsed struct{ Fingerprint string }
		if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "parse", out), &parsed) != nil || parsed.Fingerprint != report.Devices[0].Evaluated.Evidence.Fingerprint {
			t.Fatalf("parse did not reproduce evaluated configuration: exit %d, %s%s", code, out, diag)
		}
		for _, format := range []string{"text", "markdown"} {
			code, out, diag = runEnv(t, env, "", append(args, "--format", format)...)
			if code != cli.ExitOK || !strings.Contains(out, next) || !strings.Contains(out, "评估成员") {
				t.Fatalf("%s follow-up: exit %d, %s%s", format, code, out, diag)
			}
		}
	}
}

// followupArgs captures arguments exactly as a shell passes them to firemon.
func followupArgs(t *testing.T, next string) []string {
	t.Helper()
	script := "firemon() { printf '%s\\000' \"$@\"; }\n" + next
	raw, err := exec.CommandContext(t.Context(), "sh", "-c", script).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00")
}

func TestHealthUnscorablePolicy(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		input  string
		reason string
	}{
		{"set deviceconfig system hostname lab\n", "no_rules"},
		{"set deviceconfig system hostname lab\nset network shared-gateway gw\nset rulebase security rules example action deny\n", "incomplete_configuration"},
	} {
		path := filepath.Join(t.TempDir(), "lab.conf")
		if err := os.WriteFile(path, []byte(tc.input), 0o600); err != nil {
			t.Fatal(err)
		}
		args := []string{"audit", "--score", "--vendor", "paloalto", "--device-config", path, "--no-settings", "--offline", "-v"}
		code, out, msg := run(t, "", append(args, "--json")...)
		var report healthScopeReport
		if code != cli.ExitUndecided || json.Unmarshal(resultJSON(t, "health", out), &report) != nil ||
			len(report.Devices) != 1 || report.Devices[0].Score != nil || report.Devices[0].ScoreReason != tc.reason || len(report.Priorities) != 0 || !strings.Contains(out, `"score": null`) {
			t.Errorf("invalid unscorable report: exit %d %s %s", code, out, msg)
		}
		for _, format := range []string{"text", "markdown"} {
			code, out, msg = run(t, "", append(args, "--format", format)...)
			if code != cli.ExitUndecided || !strings.Contains(out, tc.reason) {
				t.Errorf("%s: exit %d %s %s", format, code, out, msg)
			}
		}
	}
}
