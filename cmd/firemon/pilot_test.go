//go:build integration

package main_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestBinaryPilot runs the same four operator requests against independently
// labelled native rules on routed, transparent and mixed data planes.
func TestBinaryPilot(t *testing.T) {
	t.Parallel()
	bin := testBinary(t)
	t.Run("logging", func(t *testing.T) { checkProcessLogging(t, bin) })
	t.Run("change-startup", func(t *testing.T) { checkChangeStartupFailure(t, bin) })
	policy, err := os.ReadFile("testdata/pilot/policy.conf")
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []struct{ name, inside, outside string }{
		{"routed", "layer3", "layer3"},
		{"transparent", "layer2", "layer2"},
		{"mixed", "layer2", "layer3"},
	} {
		t.Run("stoneos/"+mode.name, func(t *testing.T) {
			t.Parallel()
			p := binaryProbe{bin: bin, work: t.TempDir()}
			cfg, inventory := pilotFiles(t, p.work, mode.name, policy)
			id := p.importMember(t, cfg, "hillstone", "LAB", "--topology", inventory)
			var parsed struct{ Zones []struct{ Name, Mode string } }
			if code := p.json(t, &parsed, "parse", "parse", "--no-settings", "--device-config", cfg, "--dump"); code != 0 {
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
				{"explicit-deny", "10.0.0.5", "80", 4, "need-change", "deny", "22", ""},
				{"override-deny", "10.0.0.5", "80", 3, "need-change", "deny", "22", "rule id 24 before 22"},
				{"default-deny", "10.0.0.7", "443", 3, "need-change", "default-deny", "", "rule id 24"},
				{"unknown-application", "10.0.0.8", "80", 4, "indeterminate", "unknown", "23", ""},
			} {
				t.Run(ticket.name, func(t *testing.T) {
					ticket.check(t, p, inventory, id, string(policy), pilotPath{"hillstone", "inside", "outside", "198.51.100.20", "21"})
				})
			}
		})
	}
	for _, mode := range []string{"routed", "transparent", "mixed"} {
		t.Run("panos/"+mode, func(t *testing.T) {
			t.Parallel()
			checkPANPilot(t, binaryProbe{bin: bin, work: t.TempDir()}, mode)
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

// A mixed PAN-OS firewall uses an independent pair of virtual-wire ports and
// an independent pair of routed ports. Each request stays on its own data plane.
func checkPANPilot(t *testing.T, p binaryProbe, mode string) {
	t.Helper()
	read := func(file string) string {
		body, err := os.ReadFile(filepath.Join("testdata", "pilot", file))
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	policy := read("pan-policy.conf")
	topology := "set deviceconfig system hostname LAB\n"
	roster := "firewalls:\n  - name: LAB\n    zones:\n"
	type plane struct {
		name, network, mode string
		path                pilotPath
	}
	var planes []plane
	if mode != "transparent" {
		topology += read("pan-routed.conf")
		planes = append(planes, plane{"routed", "10.0.0.", "layer3", pilotPath{"palo_alto", "routed-inside", "routed-outside", "198.51.100.20", "app-block"}})
		roster += "      - {zone: routed-inside, protected: true, networks: [10.0.0.0/24]}\n"
		if mode == "mixed" {
			roster += "      - {zone: routed-outside, networks: [198.51.100.0/24]}\n"
		}
	}
	if mode != "routed" {
		topology += read("pan-transparent.conf")
		planes = append(planes, plane{"wire", "10.1.0.", "layer2", pilotPath{"palo_alto", "wire-inside", "wire-outside", "203.0.113.20", "app-block"}})
		roster += "      - {zone: wire-inside, protected: true, networks: [10.1.0.0/24]}\n      - {zone: wire-outside, networks: [203.0.113.0/24]}\n"
	}
	cfg, inventory := filepath.Join(p.work, "pa.conf"), filepath.Join(p.work, "topology.yml")
	if err := os.WriteFile(cfg, []byte(topology+policy), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inventory, []byte(roster), 0600); err != nil {
		t.Fatal(err)
	}
	id := p.importMember(t, cfg, "paloalto", "LAB", "--topology", inventory)
	var parsed struct{ Zones []struct{ Name, Mode string } }
	if c := p.json(t, &parsed, "parse", "parse", "--no-settings", "--device-config", cfg, "--dump"); c != 0 {
		t.Fatalf("parse exit %d", c)
	}
	zones := map[string]string{}
	for _, z := range parsed.Zones {
		zones[z.Name] = z.Mode
	}
	for _, plane := range planes {
		if zones[plane.path.from] != plane.mode || zones[plane.path.to] != plane.mode {
			t.Fatalf("unexpected data plane %+v", zones)
		}
		for _, ticket := range []pilotTicket{
			{"permit", plane.network + "7", "80", 0, "allowed", "permit", "allow-web", ""},
			{"explicit-deny", plane.network + "5", "80", 4, "need-change", "deny", "host-block", ""},
			{"override-deny", plane.network + "5", "80", 3, "need-change", "deny", "host-block", "move rulebase security rules T700 before host-block"},
			{"default-deny", plane.network + "7", "443", 3, "need-change", "default-deny", "", ""},
			{"unknown-application", plane.network + "8", "80", 4, "indeterminate", "unknown", "allow-web", ""},
		} {
			t.Run(plane.name+"/"+ticket.name, func(t *testing.T) { ticket.check(t, p, inventory, id, policy, plane.path) })
		}
	}
}

type pilotPath struct{ platform, from, to, dst, possible string }

type pilotTicket struct {
	name, src, port                   string
	code                              int
	status, outcome, deciding, insert string
}

type pilotFirewall struct {
	Rules []struct {
		RuleID string   `json:"rule_id"`
		Lines  []string `json:"configuration_lines"`
	}
	Undecided []struct {
		RuleID  string `json:"rule_id"`
		Action  string
		Reasons []string
	}
	Plan     struct{ Verified bool }
	Scripts  []struct{ Commands, Rollback []string }
	Artifact string
}

func (ticket pilotTicket) check(t *testing.T, p binaryProbe, inventory, id, policy string, path pilotPath) {
	t.Helper()
	dir := t.TempDir()
	var result struct {
		NeedsReview bool   `json:"needs_review"`
		WorkOrder   string `json:"work_order"`
		Flows       []struct {
			Status string
			Hops   []struct {
				EvaluatedMember struct{ Name, Host string } `json:"evaluated_member"`
				From, To        string
				Decisions       []struct {
					Outcome string
					RuleID  string `json:"rule_id"`
				}
			}
		}
		Firewalls []pilotFirewall
	}
	args := []string{"search", "--no-settings", "--strict", "--environment", "lab", "--topology", inventory, "--snapshot", id,
		"--src", ticket.src, "--dst", path.dst, "--service", ticket.port, "--name", "T700", "--plan-out", dir}
	if ticket.name == "override-deny" {
		args = append(args, "--override-deny")
	}
	code := p.json(t, &result, "search", args...)
	if code != ticket.code || result.NeedsReview != (ticket.code == 4) || len(result.Firewalls) != 1 || len(result.Flows) != 1 {
		t.Fatalf("search exit %d, review %t, firewalls %d, flows %d", code, result.NeedsReview, len(result.Firewalls), len(result.Flows))
	}
	flow := result.Flows[0]
	if flow.Status != ticket.status || len(flow.Hops) != 1 {
		t.Fatalf("flow %s with %d hops", flow.Status, len(flow.Hops))
	}
	hop := flow.Hops[0]
	if hop.EvaluatedMember.Name != "LAB" || hop.EvaluatedMember.Host != "192.0.2.30" || hop.From != path.from || hop.To != path.to || len(hop.Decisions) != 1 {
		t.Fatalf("unexpected hop %+v", hop)
	}
	if d := hop.Decisions[0]; d.RuleID != ticket.deciding || d.Outcome != ticket.outcome {
		t.Fatalf("decision %+v, want %s %s", d, ticket.outcome, ticket.deciding)
	}
	fw := result.Firewalls[0]
	var ids []string
	for _, rule := range fw.Rules {
		if len(rule.Lines) < 3 || !strings.Contains(policy, strings.Join(rule.Lines, "\n")+"\n") {
			t.Fatalf("native rule %s differs from fixture: %q", rule.RuleID, rule.Lines)
		}
		switch path.platform {
		case "hillstone":
			if rule.Lines[0] != "rule id "+rule.RuleID || rule.Lines[len(rule.Lines)-1] != "exit" {
				t.Fatalf("incomplete StoneOS rule %s", rule.RuleID)
			}
		case "palo_alto":
			prefix := "set rulebase security rules " + rule.RuleID + " "
			var original []string
			for line := range strings.SplitSeq(policy, "\n") {
				if strings.HasPrefix(line, prefix) {
					original = append(original, line)
				}
			}
			if !slices.Equal(rule.Lines, original) {
				t.Fatalf("incomplete PAN-OS rule %s", rule.RuleID)
			}
		}
		ids = append(ids, rule.RuleID)
	}
	var wantIDs []string
	if ticket.deciding != "" {
		wantIDs = append(wantIDs, ticket.deciding)
	}
	if ticket.outcome == "unknown" {
		wantIDs = append(wantIDs, path.possible)
		if len(fw.Undecided) != 1 || fw.Undecided[0].RuleID != path.possible || fw.Undecided[0].Action != "deny" || !slices.Contains(fw.Undecided[0].Reasons, "application") {
			t.Fatalf("missing possible application-based deny: %+v", fw.Undecided)
		}
	}
	slices.Sort(ids)
	slices.Sort(wantIDs)
	if !slices.Equal(ids, wantIDs) {
		t.Fatalf("reported native rule IDs %v, want %v", ids, wantIDs)
	}
	ticket.checkExport(t, p, fw, dir, result.WorkOrder, path)
}

func (ticket pilotTicket) checkExport(t *testing.T, p binaryProbe, fw pilotFirewall, dir, order string, path pilotPath) {
	t.Helper()
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ticket.code != 3 {
		if len(fw.Scripts) != 0 || fw.Artifact != "" {
			t.Fatalf("unexpected executable change: %+v", fw)
		}
		if ticket.code == 4 {
			if len(files) != 0 || order != "" || fw.Plan.Verified {
				t.Fatalf("uncertain decision produced a review: %v, %q", files, order)
			}
			return
		}
		if len(files) != 1 || filepath.Join(dir, files[0].Name()) != order || filepath.Ext(order) != ".order" {
			t.Fatalf("expected one observation order, got %v, %q", files, order)
		}
		body, err := os.ReadFile(order)
		if err != nil {
			t.Fatal(err)
		}
		var observed struct {
			Members []struct {
				Expected string
				File     string `json:"plan_file"`
				Digest   string `json:"plan_digest"`
			}
			Tickets []struct{ Hops []struct{ Cluster string } }
		}
		if err := json.Unmarshal(body, &observed); err != nil {
			t.Fatal(err)
		}
		if len(observed.Members) != 1 || observed.Members[0].Expected == "" || observed.Members[0].File != "" || observed.Members[0].Digest != "" || len(observed.Tickets) != 1 || len(observed.Tickets[0].Hops) != 1 {
			t.Fatalf("expected the unchanged member and original hop: %+v", observed)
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
	want, undo := ticket.nativeChange(path)
	if !slices.Equal(script.Commands, want) || !slices.Equal(script.Rollback, undo) {
		t.Fatalf("reviewed change differs from request: %+v", script)
	}
	var preview struct {
		Target struct{ Mgmt, Platform string }
		Script struct{ Commands, Rollback []struct{ Text string } }
	}
	if code := p.json(t, &preview, "change.show", "change", "--show", fw.Artifact, "--no-settings"); code != 0 || preview.Target.Mgmt != "192.0.2.30" || preview.Target.Platform != path.platform {
		t.Fatalf("preview exit %d, target %+v", code, preview.Target)
	}
	if path.platform == "hillstone" {
		want = slices.Concat([]string{"configure"}, want, []string{"exit"})
		undo = slices.Concat([]string{"configure"}, undo, []string{"exit"})
	} else {
		want = append(want, "commit")
		undo = append(undo, "commit")
	}
	if !matchesTransaction(preview.Script.Commands, want) || !matchesTransaction(preview.Script.Rollback, undo) {
		t.Fatal("exported device transaction differs from the operator scripts")
	}
}

func (ticket pilotTicket) nativeChange(path pilotPath) ([]string, []string) {
	if path.platform == "palo_alto" {
		src, dst := "Host_"+ticket.src, "Host_"+path.dst
		rule := "set rulebase security rules T700 "
		do := []string{"set address " + src + " ip-netmask " + ticket.src + "/32", "set address " + dst + " ip-netmask " + path.dst + "/32"}
		undo := []string{"delete rulebase security rules T700"}
		service := "service-https"
		if ticket.port == "80" {
			service = "TCP_80"
			do = append(do, "set service TCP_80 protocol tcp port 80")
			undo = append(undo, "delete service TCP_80")
		}
		for _, field := range []string{"from " + path.from, "to " + path.to, "source " + src, "destination " + dst, "application any", "service " + service, "action allow", `description "T700-By-Firemon"`, "log-start yes", "log-end yes"} {
			do = append(do, rule+field)
		}
		if ticket.insert != "" {
			do = append(do, ticket.insert)
		}
		return do, append(undo, "delete address "+dst, "delete address "+src)
	}
	src, dst := "Host_"+ticket.src, "Host_198.51.100.20"
	want := []string{fmt.Sprintf("address %q", src), "  ip " + ticket.src + "/32", "exit", fmt.Sprintf("address %q", dst), "  ip 198.51.100.20/32", "exit"}
	undo := []string{"no rule id 24"}
	service := "HTTPS"
	if ticket.port == "80" {
		// StoneOS HTTP includes TCP/8080. This request must permit TCP/80 alone.
		service = "TCP_80"
		want = append(want, `service "TCP_80"`, "  tcp dst-port 80", "exit")
		undo = append(undo, `no service "TCP_80"`)
	}
	want = append(want, ticket.insert, "  action permit", `  src-zone "inside"`, `  dst-zone "outside"`,
		fmt.Sprintf("  src-addr %q", src), fmt.Sprintf("  dst-addr %q", dst), fmt.Sprintf("  service %q", service),
		`  name "T700"`, `  description "T700-By-Firemon"`, "  log session-start", "  log session-end", "exit")
	return want, append(undo, fmt.Sprintf("no address %q", dst), fmt.Sprintf("no address %q", src))
}

func matchesTransaction(commands []struct{ Text string }, lines []string) bool {
	return slices.EqualFunc(commands, lines, func(cmd struct{ Text string }, line string) bool { return cmd.Text == line })
}

// Exercise the process wrapper too. In-process CLI tests cannot observe a
// second logger or an early exit before the JSON error has been written.
func checkProcessLogging(t *testing.T, bin string) {
	t.Helper()
	for _, level := range []string{"debug", "invalid-level"} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(initLab(t, dir), "environment.yml"), []byte("freshness: {runtime: 10m}\n"), 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), bin, "search", "--no-settings", "--json",
			"--src", "10.0.0.8", "--dst", "198.51.100.20", "--service", "80", "--device-config", "absent.conf")
		cmd.Dir = dir
		cmd.Env = []string{"HOME=" + dir, "GATEWORK_LOG_LEVEL=" + level, "GATEWORK_ENVIRONMENT=lab"}
		var diag bytes.Buffer
		cmd.Stderr = &diag
		out, err := cmd.Output()
		var doc binaryDocument
		exit, ok := errors.AsType[*exec.ExitError](err)
		if !ok || json.Unmarshal(out, &doc) != nil || !doc.matches("firemon.search", 5) {
			t.Fatalf("%s: missing search error envelope, %v, %s, %s", level, err, out, &diag)
		}
		if level == "invalid-level" {
			if exit.ExitCode() != 2 || len(doc.Issues) != 1 || doc.Issues[0].Field != "GATEWORK_LOG_LEVEL" ||
				strings.Contains(diag.String()+string(out), level) {
				t.Fatalf("bad log level: %s, %s", out, &diag)
			}
			continue
		}
		var complete int
		for line := range strings.Lines(diag.String()) {
			var event struct{ Stage string }
			if json.Unmarshal([]byte(line), &event) == nil && (event.Stage == "complete" || event.Stage == "finished") {
				complete++
			}
		}
		if complete != 1 {
			t.Fatalf("got %d completions: %s", complete, &diag)
		}
	}
}

func checkChangeStartupFailure(t *testing.T, bin string) {
	t.Helper()
	dir := t.TempDir()
	for _, action := range []string{"plan", "show", "apply", "verify"} {
		args := []string{"change", "--json", "--" + action}
		if action != "plan" {
			args = append(args, "unavailable")
		}
		cmd := exec.CommandContext(t.Context(), bin, args...)
		cmd.Env = []string{"HOME=" + dir}
		cmd.Dir = dir
		out, err := cmd.Output()
		var doc binaryDocument
		exit, ok := errors.AsType[*exec.ExitError](err)
		if !ok || exit.ExitCode() != 2 || json.Unmarshal(out, &doc) != nil || !doc.matches("firemon.change."+action, 5) || len(doc.Issues) != 1 || doc.Issues[0].Field != "gatework.yml" {
			t.Errorf("startup failure for %s: %v, %s", action, err, out)
		}
	}
}
