package cli_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/internal/cli"
)

// Current policies keep their device syntax. Object definitions are available in detailed tickets.
func TestSearchRuleReview(t *testing.T) {
	t.Parallel()
	batch := filepath.Join(t.TempDir(), "tickets.csv")
	if err := os.WriteFile(batch, []byte("A,10.0.0.5,203.0.113.208,tcp/80\nB,10.0.0.6,203.0.113.208,tcp/80\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name       string
		args       []string
		code       int
		once       []string
		detailOnly []string
	}{
		{"allowed", []string{fixtureDeviceConfig, hillstoneConf, "--src", "198.51.100.8,198.51.100.9", "--dst", "172.16.0.10", "--service", "tcp/443"}, cli.ExitOK,
			[]string{`dst-addr "web-servers"`, `service "web"`, "时间：永久", "动作：放通", "区域：untrust → dmz", "目的地址命中：web-servers = 172.16.0.10", "服务命中：web → HTTPS = tcp/443"},
			[]string{"地址 web-servers = 172.16.0.10、172.16.0.20-172.16.0.29", "服务组 web = HTTP、HTTPS、TCP_8080", "服务 TCP_8080 = tcp/8080", "ID：1  名称：web-in  顺序：第 2 条", "应用：任意", "日志：会话结束"}},
		{"explicit deny and new policy", []string{fixtureDeviceConfig, paloaltoConf, "--src", "192.0.2.7", "--dst", "10.0.0.9", "--service", "tcp/443", "--name", "REQ-9", "--override-deny"}, cli.ExitFindings,
			[]string{"新增策略 REQ-9", "新策略排在拒绝策略 block-bad 之前", "set rulebase security rules block-bad source 192.0.2.0/24"},
			[]string{"ID：block-bad  名称：block-bad  顺序：第 1 条", "服务 service-https = tcp/443", "日志：会话开始+会话结束"}},
		{"existing policy extension", []string{fixtureDeviceConfig, hillstoneConf, "--file", batch}, cli.ExitFindings,
			[]string{"修改策略 11 A", "新增源地址成员：Host_10.0.0.6"},
			[]string{"新增地址 Host_10.0.0.6 = 10.0.0.6", "修改后策略定义"}},
		{"uncertain rule", []string{fixtureDeviceConfig, hillstoneConf, "--src", "10.0.0.5", "--dst", "203.0.113.208", "--service", "tcp/443", "--no-design", "--strict"}, cli.ExitUndecided,
			[]string{"可能命中，需确认", "  unknown-keyword 42\n"}, []string{"ID：9  名称：未命名"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, flags := range [][]string{nil, {"-v"}, {"--format", "markdown"}, {"--format", "markdown", "-v"}} {
				args := append([]string{"search", "--timezone", "UTC"}, tc.args...)
				code, out, diag := run(t, "", append(args, flags...)...)
				if code != tc.code {
					t.Fatalf("%v exit %d: %s%s", flags, code, out, diag)
				}
				out = strings.ReplaceAll(out, `\_`, "_")
				for _, want := range tc.once {
					if strings.Count(out, want) != 1 {
						t.Fatalf("%v expected one %q\n%s", flags, want, out)
					}
				}
				for _, want := range tc.detailOnly {
					count := strings.Count(out, want)
					if (slices.Contains(flags, "-v") && count != 1) || (!slices.Contains(flags, "-v") && count != 0) {
						t.Errorf("%v wrong verbosity for %q (%d)\n%s", flags, want, count, out)
					}
				}
				if strings.Contains(out, "未选择修改") {
					t.Errorf("%v includes rejected candidates", flags)
				}
				if strings.Contains(out, "【新建】") || (!slices.Contains(flags, "-v") && strings.Contains(out, "引用对象")) {
					t.Errorf("%v: unexpected object annotations\n%s", flags, out)
				}
				planned := tc.name == "explicit deny and new policy" || tc.name == "existing policy extension"
				for _, section := range []string{"变更命令：", "回退命令："} {
					if strings.Contains(out, section) != planned {
						t.Errorf("%v incorrect %q output: %s", flags, section, out)
					}
				}

			}
		})
	}
	code, out, diag := run(t, "", "search", "--file", batch, fixtureDeviceConfig, hillstoneConf, "--timezone", "UTC", "--json")
	var rows []struct {
		Report struct {
			Firewalls []struct{ Planned []access.PlannedRule }
		}
	}
	if err := json.Unmarshal(resultJSON(t, "search", out), &rows); err != nil || code != cli.ExitFindings || len(rows) != 2 || len(rows[1].Report.Firewalls) != 1 || len(rows[1].Report.Firewalls[0].Planned) != 1 {
		t.Fatalf("batch JSON: %d %v %s", code, err, diag)
	}
	modified := rows[1].Report.Firewalls[0].Planned[0]
	added := modified.AddedMembers["source"]
	if modified.Kind != "modify" || modified.Original == nil || modified.Rule.RuleID != modified.Original.RuleID || len(modified.Original.Source) != 1 || len(modified.Rule.Source) != 2 || len(added) != 1 || !slices.Equal(added[0].Values, []string{"10.0.0.6"}) {
		t.Fatalf("incorrect before/after evidence: %+v", modified)
	}
}

func TestReviewNestedGroupsAndInsertionAnchor(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(hillstoneConf)
	if err != nil {
		t.Fatal(err)
	}
	var groups strings.Builder
	member := "web-servers"
	for i := range 12 {
		name := fmt.Sprintf("group-%d", i)
		fmt.Fprintf(&groups, "address %q\n  member %q\nexit\n", name, member)
		member = name
	}
	conf := strings.Replace(string(raw), "rule id 1\n", groups.String()+"rule id 1\n", 1)
	conf = strings.Replace(conf, `dst-addr "web-servers"`, `dst-addr "group-11"`, 1)
	path := filepath.Join(t.TempDir(), "nested.conf")
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"block", fixtureDeviceConfig, path, "--src", "198.51.100.8", "--dst", "172.16.0.10", "--service", "tcp/443", "--name", "TICKET", "--timezone", "UTC"}
	code, out, diag := run(t, "", append(args, "--json")...)
	var rows []struct {
		Planned []access.PlannedRule `json:"planned_rules"`
	}
	if err := json.Unmarshal(resultJSON(t, "block", out), &rows); err != nil || code != cli.ExitFindings || len(rows) != 1 || len(rows[0].Planned) != 1 {
		t.Fatalf("missing anchor JSON: %v %d %s", err, code, diag)
	}
	pr := rows[0].Planned[0]
	if pr.Anchor == nil || pr.Before != pr.Anchor.RuleID || pr.Anchor.Name != "web-in" || len(pr.Anchor.Destination) != 1 || pr.Anchor.Destination[0].Name != "group-11" {
		t.Fatalf("inserted before the wrong original rule: %+v", pr)
	}
	for _, flags := range [][]string{nil, {"-v"}} {
		code, out, diag = run(t, "", slices.Concat(args, flags)...)
		pad := "    "
		if len(flags) > 0 {
			pad = "      "
		}
		native := expectedNativeText(pr.Anchor.ConfigLines, pad)
		anchor := strings.Index(out, native)
		planned := strings.Index(out, "新增策略 TICKET")
		group := strings.Contains(out, "地址组 group-0 = web-servers")
		if code != cli.ExitFindings || len(pr.Anchor.ConfigLines) == 0 || anchor < 0 || anchor >= planned || strings.Count(out, native) != 1 ||
			!strings.Contains(out, "插入位置参照策略（原配置）") || group != (len(flags) > 0) || strings.Contains(out, "【新建】") {
			t.Fatalf("block anchor or object detail %v: %d %s%s", flags, code, out, diag)
		}
	}
	cycle := strings.Replace(conf, "address \"group-0\"\n  member \"web-servers\"", "address \"group-0\"\n  member \"group-11\"", 1)
	if err := os.WriteFile(path, []byte(cycle), 0o600); err != nil {
		t.Fatal(err)
	}
	args = []string{"search", "--no-design", "--strict", fixtureDeviceConfig, path, "--src", "198.51.100.8", "--dst", "172.16.0.10", "--service", "tcp/443"}
	for _, flags := range [][]string{nil, {"-v"}} {
		code, out, diag = run(t, "", slices.Concat(args, flags)...)
		expanded := strings.Contains(out, "group-11（循环引用，无法完整解析）")
		if code != cli.ExitUndecided || !strings.Contains(out, "需确认") || !strings.Contains(out, `dst-addr "group-11"`) || expanded != (len(flags) > 0) {
			t.Fatalf("uncertain cycle %v: %d %s%s", flags, code, out, diag)
		}
	}
}

func TestSearchPrintsUnmatchedExtensionBaselineOnce(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile(hillstoneConf)
	if err != nil {
		t.Fatal(err)
	}
	const original = `rule id 11
  name "REQ-EXT"
  action permit
  src-zone "trust"
  dst-zone "untrust"
  src-ip 10.0.0.5/32
  dst-ip 203.0.113.208/32
  service "HTTP"
exit
`
	path := filepath.Join(t.TempDir(), "edge.conf")
	if err := os.WriteFile(path, append(body, original...), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, src := range []string{"10.0.0.6", "10.0.0.5,10.0.0.6"} {
		args := []string{"search", fixtureDeviceConfig, path, "--src", src, "--dst", "203.0.113.208", "--service", "tcp/80,tcp/8080", "--timezone", "UTC"}
		code, raw, diag := run(t, "", append(args, "--json")...)
		var ticket struct {
			Firewalls []struct {
				Scripts []struct{ Commands, Rollback []string }
			}
		}
		if err := json.Unmarshal(resultJSON(t, "search", raw), &ticket); err != nil || code != cli.ExitFindings || len(ticket.Firewalls) != 1 || len(ticket.Firewalls[0].Scripts) != 1 {
			t.Fatalf("extension script for %s: %v, exit %d, %s", src, err, code, diag)
		}
		script := ticket.Firewalls[0].Scripts[0]
		for _, flags := range [][]string{nil, {"-v"}, {"--format", "markdown"}, {"--format", "markdown", "-v"}} {
			code, out, diag := run(t, "", append(args, flags...)...)
			assertSearchCommandBlock(t, out, "变更命令：", script.Commands, slices.Contains(flags, "markdown"))
			assertSearchCommandBlock(t, out, "回退命令：", script.Rollback, slices.Contains(flags, "markdown"))
			pad := "    "
			if slices.Contains(flags, "markdown") {
				pad = ""
			} else if slices.Contains(flags, "-v") {
				pad = "      "
				for _, prefix := range []string{
					"    1. 修改策略 11 REQ-EXT",
					"      修改前源地址：10.0.0.5",
					"      新增源地址成员：",
					"      修改后策略定义\n        ID：11",
					"        源地址：",
				} {
					if !strings.Contains(out, "\n"+prefix) {
						t.Errorf("extension %s %v: missing %q", src, flags, prefix)
					}
				}
			}
			want := expectedNativeText(strings.Split(strings.TrimSuffix(original, "\n"), "\n"), pad)
			if src == "10.0.0.6" && strings.Contains(out, "命中流量") {
				t.Errorf("%v: the modification baseline did not match any requested packet", flags)
			}
			beforeFields := strings.Contains(out, "修改前源地址：10.0.0.5")
			if code != cli.ExitFindings || strings.Count(out, want) != 1 || beforeFields != slices.Contains(flags, "-v") ||
				!strings.Contains(out, "新增源地址成员：") || !strings.Contains(out, `  no src-addr "Host_10.0.0.6"`) {
				t.Fatalf("extension %s %v: %d %s%s", src, flags, code, out, diag)
			}
		}
	}
}

// assertSearchCommandBlock removes only the display margin. It compares the
// remaining bytes, including native indentation and empty lines, with the script.
func assertSearchCommandBlock(t *testing.T, body, title string, raw []string, markdown bool) {
	t.Helper()
	_, section, found := strings.Cut(body, title)
	_, content, separated := strings.Cut(section, "\n\n")
	if !found || !separated || len(raw) == 0 {
		t.Fatalf("missing %s in %s", title, body)
	}
	if markdown {
		var fenced bool
		content, fenced = strings.CutPrefix(content, "```text\n")
		if !fenced {
			t.Fatalf("%s is not a literal Markdown block", title)
		}
	}
	for i, want := range raw {
		line, rest, ok := strings.Cut(content, "\n")
		if !ok {
			t.Fatalf("truncated %s at line %d", title, i+1)
		}
		if !markdown && want != "" {
			line, ok = strings.CutPrefix(line, "    ")
			if !ok {
				t.Fatalf("%s line %d lacks four-space display margin: %q", title, i+1, line)
			}
		}
		if line != want {
			t.Fatalf("%s line %d: got %q, want %q", title, i+1, line, want)
		}
		content = rest
	}
	if markdown && !strings.HasPrefix(content, "```\n") {
		t.Fatalf("unterminated %s block", title)
	}
}

// The request includes eight combinations. Only one combination hits each of
// the first two rules. The broader rule selectors must not appear as the ticket scope.
func TestSearchShowsRequestedTupleBesideEachRule(t *testing.T) {
	t.Parallel()
	base, err := os.ReadFile(paloaltoConf)
	if err != nil {
		t.Fatal(err)
	}
	network, _, found := strings.Cut(string(base), "set rulebase security rules block-bad from untrust")
	if !found {
		t.Fatal("missing fixture rule boundary")
	}
	rules := []struct{ name, action, source, destination, service string }{
		{"first", "allow", "10.0.0.0/28", "172.16.0.16/28", "service-http"},
		{"second", "deny", "10.0.0.16/28", "172.16.0.48/28", "service-https"},
		{"remainder", "allow", "any", "any", "any"},
	}
	var config strings.Builder
	config.WriteString(network)
	for _, r := range rules {
		for _, field := range []string{"from trust", "to dmz", "application any", "source " + r.source, "destination " + r.destination, "service " + r.service, "action " + r.action} {
			fmt.Fprintf(&config, "set rulebase security rules %s %s\n", r.name, field)
		}
	}
	path := filepath.Join(t.TempDir(), "rules.conf")
	if err := os.WriteFile(path, []byte(config.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"search", fixtureDeviceConfig, path, "--src", "10.0.0.5,10.0.0.19", "--dst", "172.16.0.20,172.16.0.60", "--service", "tcp/80,tcp/443", "--timezone", "UTC"}
	for _, format := range []string{"text", "markdown"} {
		for _, page := range [][]string{nil, {"--flow-page", "2"}} {
			code, body, diag := run(t, "", slices.Concat(args, []string{"--format", format, "--override-deny"}, page)...)
			if code != cli.ExitFindings || diag != "" {
				t.Fatalf("%s %v: %d %s%s", format, page, code, body, diag)
			}
			if strings.Contains(body, "访问判定") != (len(page) == 0) || (len(page) > 0 && !strings.Contains(body, "第 2 页为空")) {
				t.Errorf("%s %v: unexpected flow table or page\n%s", format, page, body)
			}
			for _, match := range []struct{ heading, firstLine, tuple string }{
				{"命中放通策略 · first", "set rulebase security rules first from trust", "10.0.0.5 → 172.16.0.20 tcp/80"},
				{"命中拒绝策略 · second", "set rulebase security rules second from trust", "10.0.0.19 → 172.16.0.60 tcp/443"},
			} {
				_, afterHeading, head := strings.Cut(body, match.heading)
				context, _, raw := strings.Cut(afterHeading, match.firstLine)
				_, actual, labelled := strings.Cut(context, "命中流量：")
				if !head || !raw || !labelled || !strings.HasPrefix(actual, match.tuple+"\n") ||
					strings.Count(actual, " → ") != 1 || strings.Contains(actual, "/28") {
					t.Errorf("%s %v: %s must precede its native block with only %s; got %q", format, page, match.heading, match.tuple, context)
				}
			}
			_, remainder, _ := strings.Cut(body, "命中放通策略 · remainder")
			remainder, _, _ = strings.Cut(remainder, "set rulebase security rules remainder from trust")
			for _, row := range []string{"10.0.0.5 → 172.16.0.20 tcp/443", "10.0.0.19 → 172.16.0.60 tcp/80"} {
				if !strings.Contains(remainder, row) {
					t.Errorf("%s %v: missing residual match %q in %s", format, page, row, remainder)
				}
			}

		}
		code, business, diag := run(t, "", slices.Concat(args, []string{"--no-design", "--format", format})...)
		if code != cli.ExitFindings || diag != "" || !strings.Contains(business, "访问判定") {
			t.Fatalf("%s: business result %d %s%s", format, code, business, diag)
		}
		for _, visible := range []string{"命中流量", "命中放通策略", "命中拒绝策略", "set rulebase"} {
			if !strings.Contains(business, visible) {
				t.Errorf("%s: business result missing %q\n%s", format, visible, business)
			}
		}
		for _, hidden := range []string{"变更命令", "回退命令"} {
			if strings.Contains(business, hidden) {
				t.Errorf("%s: business result includes %q\n%s", format, hidden, business)
			}
		}
	}
}

func TestSearchDefaultIncludesNativeObjectDefinitions(t *testing.T) {
	t.Parallel()
	code, out, diag := run(t, "", "search", fixtureDeviceConfig, hillstoneConf, "--src", "198.51.100.8", "--dst", "172.16.0.10", "--service", "tcp/443")
	if code != cli.ExitOK || !strings.Contains(out, "address \"web-servers\"\n") || !strings.Contains(out, "service \"TCP_8080\"\n") {
		t.Fatalf("missing native policy dependencies: %d %s%s", code, out, diag)
	}
}
