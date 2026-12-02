package cli_test

import (
	"encoding/json"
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
	store := filepath.Join(dir, "snapshot store")
	book := filepath.Join(dir, "operator's services.json")
	if err := os.WriteFile(book, []byte(`{"TEST":["tcp/31415"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	common := []string{"--no-settings", "--predefined-service", book, "--timezone", "UTC"}
	importArgs := append([]string{"snapshot", "import", "--config", hillstoneConf, "--name", "edge", "--snapshot-store", store}, common...)
	if code, _, msg := run(t, "", importArgs...); code != cli.ExitOK {
		t.Fatalf("import: exit %d, %s", code, msg)
	}
	conf, err := os.ReadFile(hillstoneConf)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"LAB-FW01-192.0.2.1.txt", "LAB-FW02-192.0.2.2.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), append(conf, []byte("\nha cluster 1\n")...), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	badDefault := map[string]string{"FIREMON_INVENTORY": filepath.Join(dir, "absent.yaml")}
	var baseline health.Device
	for _, tc := range []struct {
		source []string
		fleet  bool
		want   string
	}{
		{[]string{"--config", hillstoneConf, "--host", "192.0.2.1"}, false, "--host '192.0.2.1'"},
		{[]string{"--snapshot-name", "edge", "--snapshot-store", store}, false, "--snapshot-name 'edge'"},
		{[]string{"--backup-dir", dir, "--cluster", "LAB"}, true, "--cluster 'LAB'"},
	} {
		env, members := badDefault, 1
		if tc.fleet {
			env, members = nil, 2
		}
		args := append([]string{"health", "--json"}, tc.source...)
		code, out, msg := runEnv(t, env, "", append(args, common...)...)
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
		for _, want := range []string{"firemon converge", tc.source[0], tc.want, "--no-settings", "--timezone 'UTC'", `operator'\''s services.json'`, "--predefined-service"} {
			if !strings.Contains(next, want) {
				t.Errorf("%s: follow-up missing %q: %s", tc.source[0], want, next)
			}
		}
		if strings.Contains(next, "--cluster") != tc.fleet || strings.Contains(next, "--inventory") ||
			tc.source[0] == "--snapshot-name" && !strings.Contains(next, "--snapshot-store '"+store+"'") {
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
  - name: first
    cluster: 'LAB, "West"'
    snapshot: edge
    host: 192.0.2.1
  - name: second
    cluster: 'lab, "WEST"'
    snapshot: edge
    host: 192.0.2.2
`
	if err := os.WriteFile(roster, []byte(inventory), 0o600); err != nil {
		t.Fatal(err)
	}
	fleet := []string{"health", "--inventory", roster, "--snapshot-store", store, "--json"}
	code, out, diag := run(t, "", fleet...)
	var report healthScopeReport
	if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "health", out), &report) != nil || len(report.Priorities) != 2 {
		t.Fatalf("cluster selection: exit %d, %s%s", code, out, diag)
	}
	for _, pr := range report.Priorities {
		replay := healthFollowupArgs(t, pr.Next)
		if !slices.Contains(replay, "-v") {
			t.Fatalf("expected a read-only convergence report, got %v", replay)
		}
		code, out, diag = run(t, "", append(replay, "--json")...)
		var reviews []struct{ Cluster string }
		if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "converge", out), &reviews) != nil || len(reviews) != 1 || reviews[0].Cluster != pr.Cluster {
			t.Fatalf("follow-up did not select %q: exit %d, %s%s", pr.Cluster, code, out, diag)
		}
	}
	code, out, diag = run(t, "", append(fleet, "--cluster", `"LaB, ""WeSt"""`)...)
	if code != cli.ExitUsage || out != "" || !strings.Contains(diag, "--cluster") {
		t.Fatalf("ambiguous cluster: exit %d, %s%s", code, out, diag)
	}
}

func TestConflictingReviewSources(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, source := range [][]string{{"--config", hillstoneConf}, {"--snapshot-name", "absent"}, {"--host", "192.0.2.1"}} {
		for _, fleet := range []string{"--backup-dir", "--inventory"} {
			args := append([]string{"health", fleet, dir}, source...)
			code, out, diag := run(t, "", args...)
			if code != cli.ExitUsage || out != "" || !strings.Contains(diag, fleet) || !strings.Contains(diag, source[0]) {
				t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out, diag)
			}
		}
	}
	for _, command := range []string{"health", "converge"} {
		code, out, diag := run(t, "", command, "--cluster", "missing", "--config", filepath.Join(dir, "missing.conf"))
		if code != cli.ExitUsage || out != "" || !strings.Contains(diag, "--cluster") {
			t.Errorf("%s: expected invalid cluster before opening input: %d %q %q", command, code, out, diag)
		}
	}
}

func TestHealthUnreadableFollowup(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	config := filepath.Join(dir, "LAB's FW-192.0.2.5.txt")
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
		roster:   "store: snapshots\nfirewalls:\n  - name: firewall\n    snapshot: saved\n",
	} {
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	store := filepath.Join(dir, "snapshots")
	env := map[string]string{"FIREMON_CONFIG": settings}
	code, _, msg := runEnv(t, env, "", "snapshot", "import", "--config", config, "--predefined-service", book, "--name", "saved", "--snapshot-store", store)
	if code != cli.ExitOK {
		t.Fatalf("import: exit %d, %s", code, msg)
	}
	for _, source := range [][]string{{"--backup-dir", dir}, {"--inventory", roster}} {
		args := append([]string{"health", "--predefined-service", book}, source...)
		code, out, diag := runEnv(t, env, "", append(args, "--json")...)
		var report healthScopeReport
		if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "health", out), &report) != nil || len(report.Priorities) != 1 || len(report.Devices) != 1 ||
			report.Priorities[0].Worst.Factor != health.FactorUnreadable {
			t.Fatalf("%s: exit %d, %s%s", source[0], code, out, diag)
		}
		next := report.Priorities[0].Next
		replay := healthFollowupArgs(t, next)
		want := []string{"parse", "--settings", settings}
		if source[0] == "--backup-dir" {
			want = append(want, "--timezone", "UTC")
		}
		want = append(want, "--predefined-service", book)
		if source[0] == "--backup-dir" {
			want = append(want, "--host", "192.0.2.5", "--config", config)
		} else {
			want = append(want, "--snapshot-name", "saved", "--snapshot-store", store)
		}
		if diff := cmp.Diff(want, replay); diff != "" {
			t.Fatalf("follow-up arguments (-want +got):\n%s", diff)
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

// healthFollowupArgs captures arguments exactly as a shell passes them to firemon.
func healthFollowupArgs(t *testing.T, next string) []string {
	t.Helper()
	script := "firemon() { printf '%s\\000' \"$@\"; }\n" + next
	raw, err := exec.CommandContext(t.Context(), "sh", "-c", script).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00")
}
