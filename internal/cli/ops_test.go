package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/firemon/internal/cli"
)

// Operations features of search (round 2): change risk, temporary access,
// Markdown for tickets, batch tickets designed one on the other.
func TestSearch_Operations(t *testing.T) {
	t.Parallel()
	hs := []string{fixtureDeviceConfig, hillstoneConf, "--timezone", "UTC"}
	batch := filepath.Join(t.TempDir(), "tickets.csv")
	rows := "工单号,源,目的,服务\nT-1,10.0.0.5,203.0.113.208,tcp/80\nT-2,10.0.0.6,203.0.113.208,tcp/80\n"
	if err := os.WriteFile(batch, []byte(rows), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		args   []string
		code   int
		want   []string
		absent string
	}{
		{"a rule placed before a deny carries its risk", []string{"search", "-v", "--src", "203.0.113.9", "--dst", "10.0.0.5", "--service", "tcp/80", "--override-deny"}, cli.ExitFindings, []string{"风险："}, ""},
		{"temporary access expires on the device", []string{"search", "--src", "10.0.0.5", "--dst", "203.0.113.208", "--service", "tcp/80", "--until", "2026-12-31", "-vv"},
			cli.ExitFindings, []string{"expire-time 12/31/2026 23:59:00", "时间：有效期 至 2026-12-31"}, ""},
		{"an end in the past is refused", []string{"search", "--src", "10.0.0.5", "--dst", "203.0.113.208", "--service", "tcp/80", "--until", "2026-01-01"}, cli.ExitUsage, []string{"已经过去"}, ""},
		{"markdown for a ticket", []string{"search", "--format", "markdown", "--src", "10.0.0.5,10.0.0.6", "--dst", "203.0.113.208", "--service", "tcp/80"},
			cli.ExitFindings, []string{"**结论**", "拟议变更", "回退命令：", "| # | 源 | 目的 |"}, ""},
		{"batch tickets: summary, then each on the one before", []string{"search", "-v", "--file", batch},
			cli.ExitFindings, []string{"批量工单汇总（2 单）", "新增策略 T-1", "修改策略 11 T-1", "工单 T-1 执行后：需要变更", "lab-fw1(192.0.2.1)（CSV 第 2、3 行）"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			code, out, errOut := run(t, "", append(c.args, hs...)...)
			all := out + errOut
			if code != c.code {
				t.Fatalf("exit %d, want %d\n%s", code, c.code, all)
			}
			for _, w := range c.want {
				if !strings.Contains(all, w) {
					t.Fatalf("missing %q\n%s", w, all)
				}
			}
			if c.absent != "" && strings.Contains(all, c.absent) {
				t.Fatalf("unexpected %q\n%s", c.absent, all)
			}
		})
	}
}

type batchTicketStatus struct {
	DependsOn []string `json:"depends_on"`
	Report    struct{ Status string }
}

func TestBatchPriorRuleEvidence(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "tickets.csv")
	rows := "A,10.0.0.5,203.0.113.208,tcp/80\nB,10.0.0.5,203.0.113.208,tcp/80\n" +
		"C,10.0.0.6,203.0.113.208,tcp/80\nD,10.0.0.5,203.0.113.208,tcp/80\n" +
		"E,10.0.0.6,203.0.113.208,tcp/80\nF,203.0.113.9,172.16.0.10,tcp/8080\n"
	if err := os.WriteFile(path, []byte(rows), 0o600); err != nil {
		t.Fatal(err)
	}
	base := []string{"search", "--file", path, fixtureDeviceConfig, hillstoneConf, "--timezone", "UTC"}
	code, out, diag := run(t, "", append(base, "--json")...)
	var results []batchTicketStatus
	if code != cli.ExitFindings || json.Unmarshal(resultJSON(t, "search", out), &results) != nil || len(results) != 6 {
		t.Fatalf("exit %d: %s", code, diag)
	}
	for i, want := range [][]string{nil, {"A"}, {"A"}, {"A"}, {"A", "C"}, nil} {
		if !slices.Equal(results[i].DependsOn, want) {
			t.Errorf("row %d: dependencies %v, want %v", i+1, results[i].DependsOn, want)
		}
	}
	if results[1].Report.Status != "full-match" || results[4].Report.Status != "full-match" {
		t.Fatal("the dependent tickets should match the simulated policy")
	}
	for _, flags := range [][]string{nil, {"-v"}, {"--format", "markdown"}} {
		code, text, _ := run(t, "", append(base, flags...)...)
		if code != cli.ExitFindings || strings.Count(text, "需先执行工单 A，执行后此申请已放通") < 4 ||
			strings.Count(text, "需先执行工单 A、C，执行后此申请已放通") < 2 {
			t.Errorf("%v: prior changes missing from the summary or ticket detail", flags)
		}
		b, c := "=== 工单 B（", "=== 工单 C（"
		if slices.Contains(flags, "markdown") {
			b, c = "# 工单 B\n", "# 工单 C\n"
		}
		_, tail, found := strings.Cut(text, b)
		section, _, ended := strings.Cut(tail, c)
		if !found || !ended || !strings.Contains(section, "前置工单模拟") || strings.Contains(section, "rule id 11") {
			t.Errorf("%v: simulated rule presented without its provenance or as native evidence: %s", flags, section)
		}
	}
}

func TestBatchPriorPublication(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "publish.csv")
	row := ",203.0.113.9,172.16.0.10,tcp/8080\n"
	if err := os.WriteFile(path, []byte("A"+row+"B"+row), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, diag := run(t, "", "search", "--file", path, fixtureDeviceConfig, hillstoneConf, "--nat", "dnat",
		"--nat-ip", "198.51.100.82", "--nat-port", "9000", "--json")
	var tickets []batchTicketStatus
	if code != cli.ExitFindings || json.Unmarshal(resultJSON(t, "search", out), &tickets) != nil || len(tickets) != 2 ||
		tickets[1].Report.Status != "full-match" || !slices.Equal(tickets[1].DependsOn, []string{"A"}) {
		t.Fatalf("second ticket should use the first ticket's NAT: exit %d, %v, %s", code, tickets, diag)
	}
}

func TestBatchInputDiagnostics(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "tickets.csv")
	// The first ticket ID contains the word used in a header. Its physical
	// row follows a comment and a blank line.
	rows := "# 疏通申请\n\n工单-001,203.0.113.9,172.16.0.10,80\nbad,203.0.113.9,172.16.0.10,tcp/0\n"
	if err := os.WriteFile(path, []byte(rows), 0o600); err != nil {
		t.Fatal(err)
	}
	plans := filepath.Join(dir, "plans")
	args := []string{"search", fixtureDeviceConfig, hillstoneConf, "--file", path, "--format", "json", "--plan-out", plans}
	code, out, diag := run(t, "", args...)
	var results []struct {
		Ticket struct {
			ID   string `json:"ticket"`
			Line int
		}
		Error string
	}
	if err := json.Unmarshal(resultJSON(t, "search", out), &results); err != nil || code != cli.ExitUsage || len(results) != 2 ||
		results[0].Ticket.ID != "工单-001" || results[0].Ticket.Line != 3 || results[1].Error == "" || results[1].Ticket.Line != 4 || strings.TrimSpace(diag) != "invalid_arguments" {
		t.Fatalf("exit %d: %s%s", code, out, diag)
	}
	if _, err := os.Stat(plans); !os.IsNotExist(err) {
		t.Fatalf("batch with invalid input exported files: %v", err)
	}
	for _, args := range [][]string{
		{"--file", path, "--src", "203.0.113.9"},
		{"--src", "203.0.113.9", "--dst", "172.16.0.10", "--service", "80", "--at", "2026-11-20T10:00:00Z", "--plan-out", plans},
		{"--src", "203.0.113.9", "--dst", "172.16.0.10", "--service", "80", "--no-design", "--until", "2026-12-31"},
		{"--src", "203.0.113.9", "--dst", "172.16.0.10", "--service", "80", "--nat", "dnat", "--egress", "ethernet0/1"},
	} {
		code, out, diag := run(t, "", slices.Concat([]string{"search", fixtureDeviceConfig, hillstoneConf}, args)...)
		if code != cli.ExitUsage || out != "" || diag == "" {
			t.Errorf("%v: exit %d: %s%s", args, code, out, diag)
		}
	}
}

// Batch tickets on one firewall do not reuse rule IDs: the second is
// designed on the first (here to a different destination, so it cannot
// extend the first ticket's rule).
func TestSearch_BatchRuleIDs(t *testing.T) {
	t.Parallel()
	batch := filepath.Join(t.TempDir(), "tickets.csv")
	if err := os.WriteFile(batch, []byte("T-1,10.0.0.5,203.0.113.208,tcp/80\nT-2,10.0.0.6,203.0.113.210,tcp/8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, out, errOut := run(t, "", "search", "--json", "--file", batch, fixtureDeviceConfig, hillstoneConf, "--timezone", "UTC")
	var results []struct {
		Report struct {
			Firewalls []struct {
				Planned []struct {
					Rule struct {
						RuleID string `json:"rule_id"`
					} `json:"rule"`
				} `json:"planned"`
			} `json:"firewalls"`
		} `json:"report"`
	}
	if err := json.Unmarshal(resultJSON(t, "search", out), &results); err != nil || len(results) != 2 {
		t.Fatalf("%v\n%s%s", err, out, errOut)
	}
	ids := map[string]bool{}
	for _, r := range results {
		for _, f := range r.Report.Firewalls {
			for _, p := range f.Planned {
				if ids[p.Rule.RuleID] {
					t.Fatalf("rule ID %s planned twice", p.Rule.RuleID)
				}
				ids[p.Rule.RuleID] = true
			}
		}
	}
	if len(ids) != 2 {
		t.Fatalf("planned rules %v", ids)
	}
}

// The first source is permitted by web-in and the second is denied by
// block-bad. The proposal for the latter must never look like current access.
func TestSearch_MixedSourceOutputLevels(t *testing.T) {
	t.Parallel()
	args := []string{"search", fixtureDeviceConfig, paloaltoConf, "--src", "203.0.113.9,192.0.2.7", "--dst", "198.51.100.80", "--service", "80", "--name", "REQ-MIXED", "--override-deny"}
	code, out, diag := run(t, "", append(args, "--json")...)
	var ticket struct {
		Firewalls []struct {
			Rules []struct {
				ID      string   `json:"rule_id"`
				Lines   []string `json:"configuration_lines"`
				Objects []string `json:"object_configuration_lines"`
			}
			Scripts []struct{ Commands, Rollback []string }
		}
	}
	if err := json.Unmarshal(resultJSON(t, "search", out), &ticket); err != nil || code != cli.ExitFindings || len(ticket.Firewalls) != 1 || len(ticket.Firewalls[0].Scripts) != 1 || len(ticket.Firewalls[0].Rules) != 2 {
		t.Fatalf("missing raw ticket evidence: %v %s", err, diag)
	}
	device := ticket.Firewalls[0]
	script := device.Scripts[0]
	for _, format := range []string{"text", "markdown"} {
		for _, detail := range [][]string{nil, {"-v"}, {"-vv"}} {
			code, out, diag := run(t, "", slices.Concat(args, []string{"--format", format}, detail)...)
			if code != cli.ExitFindings {
				t.Fatalf("%s %v: exit %d: %s", format, detail, code, diag)
			}
			values := []string{"结论", "192.0.2.7", "block-bad", "web-in", "REQ-MIXED"}
			if len(detail) > 0 {
				values = append(values, "203.0.113.9")
			}
			for _, value := range values {
				if !strings.Contains(out, value) {
					t.Fatalf("%s %v missing %q: %s", format, detail, value, out)
				}
			}
			textOut := strings.ReplaceAll(out, `\_`, "_")
			for _, dependency := range []struct{ definition, policy string }{
				{"地址 public-web = 198.51.100.80", "命中放通策略"},
				{"新增地址 Host_192.0.2.7 = 192.0.2.7", "新增策略 REQ-MIXED"},
			} {
				definition := strings.Index(textOut, dependency.definition)
				if len(detail) == 0 {
					if definition >= 0 {
						t.Errorf("%s: default showed object definition %q", format, dependency.definition)
					}
				} else if strings.Count(textOut, dependency.definition) != 1 || definition >= strings.Index(textOut, dependency.policy) {
					t.Errorf("%s %v expected one %q before %q\n%s", format, detail, dependency.definition, dependency.policy, out)
				}
			}
			if len(detail) == 0 {
				for _, unwanted := range []string{"引用对象", "源 192.0.2.0/24 → 目的 任意", "源 Host_192.0.2.7 → 目的 public-web"} {
					if strings.Contains(textOut, unwanted) {
						t.Errorf("%s: default duplicated native evidence with %q", format, unwanted)
					}
				}
			} else if format == "text" {
				for _, prefix := range []string{
					"  命中拒绝策略\n    ID：block-bad",
					"      源地址：192.0.2.0/24",
					"    1. 新增策略 REQ-MIXED",
					"      ID：REQ-MIXED",
				} {
					if !strings.Contains(out, "\n"+prefix) {
						t.Errorf("%v: incorrect layout or missing evidence: %q", detail, prefix)
					}
				}
			}
			lastBlock := -1
			for i, section := range []struct {
				title string
				pad   string
				lines []string
			}{
				{"配置原文 · 策略 " + device.Rules[0].ID, "    ", slices.Concat(device.Rules[0].Objects, device.Rules[0].Lines)},
				{"配置原文 · 策略 " + device.Rules[1].ID, "    ", slices.Concat(device.Rules[1].Objects, device.Rules[1].Lines)},
				{"变更命令：lab-pa1", "  ", script.Commands},
				{"回退命令：lab-pa1", "  ", script.Rollback},
			} {
				if i < len(device.Rules) && len(detail) == 0 {
					role := []string{"命中拒绝策略", "命中放通策略"}[i]
					section.title = role + " · " + device.Rules[i].ID
					section.pad = "  "
				}
				pad := ""
				if format == "text" {
					pad = section.pad + "  "
				}
				block := expectedNativeText(section.lines, pad)
				at := strings.Index(out, block)
				if len(section.lines) == 0 || strings.Count(out, block) != 1 || at <= lastBlock {
					t.Fatalf("%s %v: section missing, duplicated, out of order, or changed: %s\n%s", format, detail, section.title, out)
				}
				before, after := out[:at], out[at+len(block):]
				title := "\n" + section.pad + section.title
				endOfCaption, endOfBlock := "\n\n", "\n"
				if format == "markdown" {
					title = "\n**" + section.title
					endOfCaption, endOfBlock = "\n\n```text\n", "```\n"
				}
				if !strings.Contains(before[lastBlock+1:], title) || !strings.HasSuffix(before, endOfCaption) || !strings.HasPrefix(after, endOfBlock) {
					t.Fatalf("%s %v: missing or misplaced caption or margin for %s", format, detail, section.title)
				}
				if i < len(device.Rules) {
					source := map[string]string{"block-bad": "192.0.2.7", "web-in": "203.0.113.9"}[device.Rules[i].ID]
					_, match, _ := strings.Cut(before[lastBlock+1:], title)
					want := source + " → 198.51.100.80 tcp/80"
					if !strings.Contains(match, want) || strings.Contains(match, "172.16.0.10 tcp/8080") {
						t.Fatalf("%s %v: expected client packet %q next to %s, got %s", format, detail, want, device.Rules[i].ID, match)
					}
				}
				lastBlock = at
			}
			if got := strings.Contains(out, "配置依据："); got != (len(detail) > 0) {
				t.Errorf("%s %v: wrong level for snapshot metadata", format, detail)
			}
			for _, label := range []string{"变更命令：lab-pa1", "回退命令：lab-pa1"} {
				if strings.Count(out, label) != 1 {
					t.Errorf("%s %v missing operation target %q", format, detail, label)
				}
			}
		}
	}
}

// expectedNativeText keeps each vendor line verbatim after its display margin.
func expectedNativeText(lines []string, pad string) string {
	var block strings.Builder
	for _, line := range lines {
		if line != "" {
			block.WriteString(pad)
		}
		block.WriteString(line)
		block.WriteByte('\n')
	}
	return block.String()
}

// converge and audit answer with a summary; -v lists the findings.
func TestConvergeAndAudit_SummaryByDefault(t *testing.T) {
	t.Parallel()
	for _, cmd := range []string{"converge", "audit"} {
		_, brief, errOut := run(t, "", cmd, fixtureDeviceConfig, hillstoneConf, "--timezone", "UTC")
		_, detail, _ := run(t, "", cmd, "-v", fixtureDeviceConfig, hillstoneConf, "--timezone", "UTC")
		if lines := strings.Count(brief, "\n"); lines > 15 || lines == 0 {
			t.Fatalf("%s summary has %d lines\n%s%s", cmd, lines, brief, errOut)
		}
		if strings.Count(detail, "\n") <= strings.Count(brief, "\n") {
			t.Fatalf("%s -v lists nothing more\n%s", cmd, detail)
		}
	}
}

// An address reference in a disabled rule is still relevant to retiring a host.
func TestAddressUsageShowsDisabledRule(t *testing.T) {
	t.Parallel()
	// Rule 7 has a resolved source in this network and a domain-only destination.
	args := []string{"usage", fixtureDeviceConfig, hillstoneConf, "--addr", "10.0.0.0/16"}
	code, out, diag := run(t, "", args...)
	if code != cli.ExitOK || !strings.Contains(out, "策略 7（第 3 条，放通，已禁用") {
		t.Fatalf("disabled reference: %d %s%s", code, out, diag)
	}
	code, out, diag = run(t, "", "usage", fixtureDeviceConfig, hillstoneConf, "--addr", "192.0.2.77")
	if code != cli.ExitOK || !strings.Contains(out, "未找到") || strings.Contains(out, "策略 7") {
		t.Fatalf("domain-only destination is not a resolved IP reference: %d %s%s", code, out, diag)
	}
	code, out, diag = run(t, "", append(args, "--json")...)
	var devices []struct {
		Rules []struct {
			RuleID     string `json:"rule_id"`
			RuleNumber int    `json:"rule_number"`
			Disabled   bool
		}
	}
	if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "usage", out), &devices) != nil || len(devices) != 1 {
		t.Fatalf("usage JSON: %d %s", code, diag)
	}
	for _, rule := range devices[0].Rules {
		if rule.RuleID == "7" && rule.RuleNumber == 3 && rule.Disabled {
			return
		}
	}
	t.Fatal("disabled policy missing from usage JSON")
}

func TestSearch_CurrentPermitWithWiderRequest(t *testing.T) {
	t.Parallel()
	// On Tuesday at 10:00 UTC rule 8 permits SSH during work hours.
	// Neither permanent access nor a continuous grant to Thursday is covered.
	cfg := []string{"search", fixtureDeviceConfig, hillstoneConf, "--timezone", "UTC"}
	request := []string{"--src", "10.0.0.5", "--dst", "203.0.113.208", "--service", "22"}
	csv := filepath.Join(t.TempDir(), "tickets.csv")
	if err := os.WriteFile(csv, []byte("EXT,10.0.0.5,203.0.113.208,22,,,2026-11-19\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, scope := range [][]string{request, slices.Concat(request, []string{"--until", "2026-11-19"}), {"--file", csv}} {
		for _, opts := range [][]string{nil, {"-v"}, {"--format", "markdown"}, {"--format", "markdown", "-v"}, {"--json"}} {
			code, out, diag := run(t, "", slices.Concat(cfg, scope, opts)...)
			if code != cli.ExitFindings {
				t.Fatalf("%v %v: exit %d, expected verified change: %s%s", scope, opts, code, out, diag)
			}
			if slices.Contains(opts, "--json") {
				for _, required := range []struct {
					key   string
					value any
				}{{"status", "full-match"}, {"status", "allowed"}, {"disposition", "verified_change"}, {"needs_review", false}} {
					if !hasField(t, out, required.key, required.value) {
						t.Errorf("%v: missing %s=%v: %s", scope, required.key, required.value, out)
					}
				}
			} else if !strings.Contains(out, "需要变更") || !strings.Contains(out, "放通") || !strings.Contains(out, "新增") || strings.Contains(out, "无需变更") {
				t.Errorf("%v %v: %s", scope, opts, out)
			}
		}
	}
	// A separate expiry on a named schedule cannot be certified, even
	// while SSH happens to be allowed. No artifact may be written.
	plans := t.TempDir()
	code, out, diag := run(t, "", slices.Concat(cfg, request, []string{"--host", "192.0.2.8", "--schedule", "worktime", "--until", "2026-11-19", "--plan-out", plans, "--json"})...)
	files, err := os.ReadDir(plans)
	if code != cli.ExitUndecided || !hasField(t, out, "status", "full-match") || !hasField(t, out, "disposition", "review_required") ||
		strings.Contains(out, `"artifact"`) || err != nil || len(files) > 0 {
		t.Fatalf("unverified schedule exported %v, %v: %d %s%s", files, err, code, out, diag)
	}
	code, out, diag = run(t, "", slices.Concat(cfg, []string{"--file", csv, "--at", "2026-11-17T10:00:00Z", "--json"})...)
	if code != cli.ExitUsage || !json.Valid([]byte(out)) || !strings.Contains(out, "--at") || strings.TrimSpace(diag) != "invalid_arguments" {
		t.Errorf("as-of lookup with a grant window: %d %s%s", code, out, diag)
	}
}

func TestSnapshotDeadlineUsesRecordedZone(t *testing.T) {
	t.Parallel()
	env, id := importFirewallDir(t, firewallFiles(t, "clock", hillstoneConf), "--timezone", "America/New_York")
	settings := filepath.Join(t.TempDir(), "firemon.yml")
	if err := os.WriteFile(settings, []byte("timezone: America/New_York\nenvironment: lab\nsnapshot: "+id+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	env["FIREMON_CONFIG"] = settings
	source := []string{"--snapshot", id}
	for _, tc := range []struct{ until, want string }{
		{"2027-03-13", "3/13/2027 23:59:00"},
		{"2027-03-14", "3/14/2027 23:59:00"},
		{"2027-11-07", "11/7/2027 23:59:00"},
		{"2027-03-15T03:59:00Z", "3/14/2027 23:59:00"},
	} {
		args := append([]string{"search", "-vv", "--src", "10.0.0.5", "--dst", "203.0.113.208", "--service", "tcp/80", "--until", tc.until}, source...)
		code, out, diag := runEnv(t, env, "", args...)
		if code != cli.ExitFindings || !strings.Contains(out, "expire-time "+tc.want) {
			t.Errorf("--until %s: exit %d %s%s", tc.until, code, out, diag)
		}
	}
	for _, tc := range []struct {
		zone string
		want int
	}{
		{"America/New_York", cli.ExitOK}, {"UTC", cli.ExitOK}, {"Invalid/OperatorTimeZone", cli.ExitUsage},
	} {
		code, _, diag := runEnv(t, env, "", append([]string{"parse", "--timezone", tc.zone}, source...)...)
		if code != tc.want {
			t.Errorf("--timezone %s: exit %d %s", tc.zone, code, diag)
		}
	}
}

func TestSettingsValidateTimezone(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "settings.yml")
	if err := os.WriteFile(path, []byte("timezone: Invalid/OperatorTimeZone\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"settings", "validate", path}, {"parse", "--settings", path, fixtureDeviceConfig, hillstoneConf}} {
		if code, out, _ := run(t, "", args...); code != cli.ExitUsage || out != "" {
			t.Errorf("%v: exit %d %s", args, code, out)
		}
	}
}

func TestSearchAccessAndChangeViews(t *testing.T) {
	t.Parallel()
	args := []string{"search", fixtureDeviceConfig, paloaltoConf, "--src", "203.0.113.9,192.0.2.7", "--dst", "198.51.100.80", "--service", "80"}
	for _, format := range []string{"text", "markdown"} {
		for _, access := range []bool{false, true} {
			flags := []string{"--format", format}
			if access {
				flags = append(flags, "--no-design")
			} else {
				flags = append(flags, "--override-deny")
			}
			code, out, diag := run(t, "", slices.Concat(args, flags)...)
			if code != cli.ExitFindings || diag != "" {
				t.Fatalf("%s access=%t: %d %s", format, access, code, diag)
			}
			for _, device := range []string{"变更命令：", "回退命令："} {
				if strings.Contains(out, device) == access {
					t.Errorf("%s access=%t: wrong visibility of %q\n%s", format, access, device, out)
				}
			}
			if !strings.Contains(out, "203.0.113.9") {
				t.Errorf("%s access=%t: missing requested source", format, access)
			}
			for _, flow := range []string{"lab-pa1", "block-bad", "明确拒绝", "访问判定"} {
				if !strings.Contains(out, flow) {
					t.Errorf("%s access=%t: wrong visibility of %q\n%s", format, access, flow, out)
				}
			}
			for _, original := range []string{"set rulebase security rules block-bad source ", "set rulebase security rules web-in action allow"} {
				if strings.Count(out, original) != 1 {
					t.Errorf("%s access=%t: wrong visibility of original %q\n%s", format, access, original, out)
				}
			}
		}
	}
}
