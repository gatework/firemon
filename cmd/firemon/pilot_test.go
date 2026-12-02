//go:build integration

package main_test

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestBinaryPilot runs the same four operator requests against independently
// labelled StoneOS rules on routed, transparent and mixed data planes.
func TestBinaryPilot(t *testing.T) {
	t.Parallel()
	bin := testBinary(t)
	policy, err := os.ReadFile("testdata/pilot/policy.conf")
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []struct{ name, inside, outside string }{
		{"routed", "layer3", "layer3"},
		{"transparent", "layer2", "layer2"},
		{"mixed", "layer2", "layer3"},
	} {
		t.Run(mode.name, func(t *testing.T) {
			t.Parallel()
			p := binaryProbe{bin: bin, work: t.TempDir()}
			cfg, inventory := pilotFiles(t, p.work, mode.name, policy)
			id := p.importMember(t, cfg, "hillstone", "LAB")
			var parsed struct{ Zones []struct{ Name, Mode string } }
			if code := p.json(t, &parsed, "parse", "--no-settings", "--device-config", cfg, "--dump"); code != 0 {
				t.Fatalf("parse exit %d", code)
			}
			zones := map[string]string{}
			for _, zone := range parsed.Zones {
				zones[zone.Name] = zone.Mode
			}
			if zones["inside"] != mode.inside || zones["outside"] != mode.outside {
				t.Fatalf("unexpected data plane %v", zones)
			}
			for _, ticket := range []pilotTicket{
				{"permit", "10.0.0.7", "80", 0, "allowed", "permit", "23", ""},
				{"explicit-deny", "10.0.0.5", "80", 3, "need-change", "deny", "22", "rule id 24 before 22"},
				{"default-deny", "10.0.0.7", "443", 3, "need-change", "default-deny", "", "rule id 24"},
				{"unknown-application", "10.0.0.8", "80", 4, "indeterminate", "unknown", "23", ""},
			} {
				t.Run(ticket.name, func(t *testing.T) {
					ticket.check(t, p, inventory, id, string(policy))
				})
			}
		})
	}
}

func pilotFiles(t *testing.T, dir, mode string, policy []byte) (string, string) {
	t.Helper()
	topology, err := os.ReadFile(filepath.Join("testdata", "pilot", mode+".conf"))
	if err != nil {
		t.Fatal(err)
	}
	backups := filepath.Join(dir, "backups")
	if err = os.Mkdir(backups, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(backups, "LAB-192.0.2.30.txt")
	if err = os.WriteFile(cfg, slices.Concat(topology, policy), 0600); err != nil {
		t.Fatal(err)
	}
	roster := "firewalls:\n  - name: LAB\n    zones:\n      - {zone: inside, protected: true, networks: [10.0.0.0/24]}\n"
	if mode != "routed" {
		roster += "      - {zone: outside, networks: [0.0.0.0/0]}\n"
	}
	inventory := filepath.Join(dir, "inventory.yaml")
	if err = os.WriteFile(inventory, []byte(roster), 0600); err != nil {
		t.Fatal(err)
	}
	return cfg, inventory
}

type pilotTicket struct {
	name, src, port                   string
	code                              int
	status, outcome, deciding, insert string
}

type pilotFirewall struct {
	Rules []struct {
		Rule  string
		Lines []string `json:"configuration_lines"`
	}
	Undecided []struct {
		Rule, Action string
		Reasons      []string
	}
	Plan     struct{ Verified bool }
	Scripts  []struct{ Commands, Rollback []string }
	Artifact string
}

func (ticket pilotTicket) check(t *testing.T, p binaryProbe, inventory, id, policy string) {
	t.Helper()
	dir := t.TempDir()
	var result struct {
		NeedsReview bool   `json:"needs_review"`
		WorkOrder   string `json:"work_order"`
		Flows       []struct {
			Status string
			Hops   []struct {
				Device    struct{ Name, Host string }
				From, To  string
				Decisions []struct{ Outcome, Rule string }
			}
		}
		Firewalls []pilotFirewall
	}
	code := p.json(t, &result, "search", "--no-settings", "--strict", "--environment", "lab", "--topology", inventory, "--snapshot", id,
		"--src", ticket.src, "--dst", "198.51.100.20", "--service", ticket.port, "--name", "T700", "--plan-out", dir)
	if code != ticket.code || result.NeedsReview != (ticket.code == 4) || len(result.Firewalls) != 1 || len(result.Flows) != 1 {
		t.Fatalf("search exit %d, review %t, firewalls %d, flows %d", code, result.NeedsReview, len(result.Firewalls), len(result.Flows))
	}
	flow := result.Flows[0]
	if flow.Status != ticket.status || len(flow.Hops) != 1 {
		t.Fatalf("flow %s with %d hops", flow.Status, len(flow.Hops))
	}
	hop := flow.Hops[0]
	if hop.Device.Name != "LAB" || hop.Device.Host != "192.0.2.30" || hop.From != "inside" || hop.To != "outside" || len(hop.Decisions) != 1 {
		t.Fatalf("unexpected hop %+v", hop)
	}
	if d := hop.Decisions[0]; d.Rule != ticket.deciding || d.Outcome != ticket.outcome {
		t.Fatalf("decision %+v, want %s %s", d, ticket.outcome, ticket.deciding)
	}
	fw := result.Firewalls[0]
	var ids []string
	for _, rule := range fw.Rules {
		if len(rule.Lines) < 3 || rule.Lines[0] != "rule id "+rule.Rule || rule.Lines[len(rule.Lines)-1] != "exit" || !strings.Contains(policy, strings.Join(rule.Lines, "\n")+"\n") {
			t.Fatalf("native rule %s differs from fixture: %q", rule.Rule, rule.Lines)
		}
		ids = append(ids, rule.Rule)
	}
	var wantIDs []string
	if ticket.deciding != "" {
		wantIDs = append(wantIDs, ticket.deciding)
	}
	if ticket.code == 4 {
		wantIDs = append(wantIDs, "21")
		if len(fw.Undecided) != 1 || fw.Undecided[0].Rule != "21" || fw.Undecided[0].Action != "deny" || !slices.Contains(fw.Undecided[0].Reasons, "application") {
			t.Fatalf("missing possible application-based deny: %+v", fw.Undecided)
		}
	}
	slices.Sort(ids)
	slices.Sort(wantIDs)
	if !slices.Equal(ids, wantIDs) {
		t.Fatalf("reported native rule IDs %v, want %v", ids, wantIDs)
	}
	ticket.checkExport(t, p, fw, dir, result.WorkOrder)
}

func (ticket pilotTicket) checkExport(t *testing.T, p binaryProbe, fw pilotFirewall, dir, order string) {
	t.Helper()
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ticket.code != 3 {
		// A settled permit exports a verification order without a device plan.
		if ticket.code == 0 {
			if filepath.Dir(order) != dir || filepath.Ext(order) != ".order" || len(files) != 1 || filepath.Base(order) != files[0].Name() {
				t.Fatalf("missing verification order: %q, files %v", order, files)
			}
		} else if len(files) != 0 || order != "" || fw.Plan.Verified {
			t.Fatalf("indeterminate access exported a review: %q, files %v", order, files)
		}
		if len(fw.Scripts) != 0 || fw.Artifact != "" {
			t.Fatalf("unexpected executable change: files %v, scripts %d, artifact %q, order %q, verified %t", files, len(fw.Scripts), fw.Artifact, order, fw.Plan.Verified)
		}
		return
	}
	if len(files) != 2 || len(fw.Scripts) != 1 || !fw.Plan.Verified || filepath.Dir(order) != dir || filepath.Ext(order) != ".order" || filepath.Dir(fw.Artifact) != dir || filepath.Ext(fw.Artifact) != ".json" {
		t.Fatalf("incomplete change: files %v, scripts %d, artifact %q, order %q, verified %t", files, len(fw.Scripts), fw.Artifact, order, fw.Plan.Verified)
	}
	if _, err := os.Stat(order); err != nil {
		t.Fatal(err)
	}
	script := fw.Scripts[0]
	service := "HTTP"
	if ticket.port == "443" {
		service = "HTTPS"
	}
	src, dst := "Host_"+ticket.src, "Host_198.51.100.20"
	want := []string{fmt.Sprintf("address %q", src), "  ip " + ticket.src + "/32", "exit", fmt.Sprintf("address %q", dst), "  ip 198.51.100.20/32", "exit",
		ticket.insert, "  action permit", `  src-zone "inside"`, `  dst-zone "outside"`, fmt.Sprintf("  src-addr %q", src), fmt.Sprintf("  dst-addr %q", dst), fmt.Sprintf("  service %q", service),
		`  name "T700"`, `  description "T700-By-Firemon"`, "  log session-start", "  log session-end", "exit"}
	undo := []string{"no rule id 24", fmt.Sprintf("no address %q", dst), fmt.Sprintf("no address %q", src)}
	if !slices.Equal(script.Commands, want) || !slices.Equal(script.Rollback, undo) {
		t.Fatalf("reviewed change differs from request: %+v", script)
	}
	var preview struct {
		Target struct{ Mgmt, Platform string }
		Script struct{ Commands, Rollback []struct{ Text string } }
	}
	if code := p.json(t, &preview, "change", "show", fw.Artifact, "--no-settings"); code != 0 || preview.Target.Mgmt != "192.0.2.30" || preview.Target.Platform != "hillstone" {
		t.Fatalf("preview exit %d, target %+v", code, preview.Target)
	}
	if !matchesTransaction(preview.Script.Commands, want) || !matchesTransaction(preview.Script.Rollback, undo) {
		t.Fatal("exported device transaction differs from the operator scripts")
	}
}

func matchesTransaction(commands []struct{ Text string }, lines []string) bool {
	want := slices.Concat([]string{"configure"}, lines, []string{"exit"})
	return slices.EqualFunc(commands, want, func(cmd struct{ Text string }, line string) bool { return cmd.Text == line })
}
