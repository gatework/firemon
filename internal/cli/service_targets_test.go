package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/change"

	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/cli"
	"github.com/gatework/firemon/planfile"
)

func TestSearchServiceTargets(t *testing.T) {
	base := []string{"search", fixtureDeviceConfig, paloaltoConf, "--src", "10.0.0.5", "--dst", "203.0.113.80", "--json"}
	for _, tc := range []struct {
		service, application, verdict string
		count                         int
	}{
		{"443,app:ssh", "", "partial", 2},
		{"443", "ssh", "denied", 1},
		{"app:ssh", "", "denied", 1},
	} {
		args := append(slices.Clone(base), "--no-design", "--service", tc.service)
		if tc.application != "" {
			args = append(args, "--application", tc.application)
		}
		code, raw, diag := run(t, "", args...)
		var report struct {
			Verdict string
			Flows   []struct {
				Service, Status string
				Applications    []string
			}
		}
		if err := json.Unmarshal(resultJSON(t, "search", raw), &report); err != nil || code != cli.ExitFindings || len(report.Flows) != tc.count || report.Verdict != tc.verdict {
			t.Fatalf("%s %s: exit %d: %+v %v %s", tc.service, tc.application, code, report, err, diag)
		}
		if tc.count == 2 && (report.Flows[0].Service != "tcp/443" || report.Flows[0].Status != "allowed" || report.Flows[1].Status != "need-change" || !slices.Contains(report.Flows[1].Applications, "SSH")) {
			t.Fatalf("mixed flows: %+v", report.Flows)
		}
	}
}

func TestPlanServiceTargets(t *testing.T) {
	base := []string{"search", fixtureDeviceConfig, paloaltoConf, "--src", "10.0.0.5", "--dst", "172.16.0.40", "--service", "443,app:ssh", "--name", "MIX"}
	code, out, diag := run(t, "", base...)
	if code != cli.ExitFindings || !strings.Contains(out, "application ssh") || !strings.Contains(out, "MIX_2 service TCP_22") || !strings.Contains(out, "MIX service service-https") {
		t.Fatalf("mixed plan exit %d: %s%s", code, out, diag)
	}
	path := filepath.Join(t.TempDir(), "tickets.csv")
	if err := os.WriteFile(path, []byte("ticket,src,dst,service,from,to,until,description,application\nA,10.0.0.5,203.0.113.80,\"443,app:ssh\"\nB,10.0.0.5,203.0.113.80,443,,,,,ssh\n"), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, diag = run(t, "", "search", fixtureDeviceConfig, paloaltoConf, "--file", path, "--no-design")
	if code != cli.ExitFindings || !strings.Contains(out, "tcp/443（应用 SSH）") || !strings.Contains(out, "应用 SSH") {
		t.Fatalf("CSV exit %d: %s%s", code, out, diag)
	}
}

// The current SSL premise covers 443 for a lookup. A port-only approval
// also covers other applications, independently of the SSH target.
func TestServiceTargetApproval(t *testing.T) {
	t.Parallel()
	env, id := importFirewallFiles(t, "edge", paloaltoConf)
	args := []string{"search", "--snapshot", id, "--select", "edge", "--src", "10.0.0.5", "--dst", "203.0.113.80", "--service", "443,app:ssh", "--name", "MIX"}
	code, out, diag := runEnv(t, env, "", args...)
	if code != cli.ExitFindings || !strings.Contains(out, "未指定应用的端口覆盖任意应用") {
		t.Fatalf("missing scope warning: exit %d, %s%s", code, out, diag)
	}
	code, out, diag = runEnv(t, env, "", append(args, "--plan-out", t.TempDir(), "--json")...)
	var report struct {
		Devices   []struct{ Added []struct{ Flows []int } }
		Firewalls []struct{ Artifact string }
		WorkOrder string `json:"work_order"`
	}
	if err := json.Unmarshal(resultJSON(t, "search", out), &report); code != cli.ExitFindings || err != nil || len(report.Firewalls) != 1 || len(report.Devices) != 1 {
		t.Fatalf("export: exit %d, %v %s", code, err, diag)
	}
	added := report.Devices[0].Added
	if len(added) != 2 || !slices.Equal(added[0].Flows, []int{1}) || !slices.Equal(added[1].Flows, []int{2}) {
		t.Fatalf("wrong flow attribution: %+v", added)
	}
	data, err := os.ReadFile(report.WorkOrder)
	if err != nil {
		t.Fatal(err)
	}
	var order struct {
		Tickets []struct {
			Hops []struct{ Intents []design.Intent }
		}
	}
	if err := json.Unmarshal(data, &order); err != nil || len(order.Tickets) != 1 || len(order.Tickets[0].Hops) != 1 {
		t.Fatalf("invalid order: %v", err)
	}
	intents := order.Tickets[0].Hops[0].Intents
	if len(intents) != 2 || len(intents[0].Applications) != 0 || !slices.Equal(intents[1].Applications, []string{"ssh"}) {
		t.Fatalf("approval selectors: %+v", intents)
	}
	checkTargetReplay(t, env, id, report.Firewalls[0].Artifact)
}

func checkTargetReplay(t *testing.T, env map[string]string, id, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := planfile.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	code, out, diag := runEnv(t, env, "", "change", "--plan", "--snapshot", id, "--select", "edge", "--plan-file", path, "--journal", t.TempDir(), "--json")
	var plan struct {
		Digest string
		Script change.Script
	}
	if err := json.Unmarshal(resultJSON(t, "change.plan", out), &plan); code != cli.ExitOK || err != nil || plan.Digest != string(doc.Digest()) ||
		!slices.Equal(plan.Script.Commands, doc.Script().Commands) || len(plan.Script.Rollback) == 0 || !slices.Equal(plan.Script.Rollback, doc.Script().Rollback) {
		t.Fatalf("reloaded approval differs: exit %d, %v %s", code, err, diag)
	}
}
