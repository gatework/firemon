package cli_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/firemon/internal/cli"
	"github.com/gatework/firemon/report"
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
			[]string{`dst-addr "web-servers"`, `service "web"`},
			[]string{"地址 web-servers = 172.16.0.10、172.16.0.20-172.16.0.29", "服务组 web = HTTP、HTTPS、TCP_8080", "服务 TCP_8080 = tcp/8080", "ID：1  名称：web-in  顺序：第 2 条", "应用：任意", "时间：永久", "日志：会话结束"}},
		{"explicit deny and new policy", []string{fixtureDeviceConfig, paloaltoConf, "--src", "192.0.2.7", "--dst", "10.0.0.9", "--service", "tcp/443", "--name", "REQ-9"}, cli.ExitNotAllowed,
			[]string{"新增策略 REQ-9", "set rulebase security rules block-bad source 192.0.2.0/24", "新策略排在拒绝策略 block-bad 之前"},
			[]string{"ID：block-bad  名称：block-bad  顺序：第 1 条", "服务 service-https = tcp/443", "日志：会话开始+会话结束"}},
		{"existing policy extension", []string{fixtureDeviceConfig, hillstoneConf, "--file", batch}, cli.ExitNotAllowed,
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
			Firewalls []struct{ Planned []report.PlannedRule }
		}
	}
	if err := json.Unmarshal(resultJSON(t, "search", out), &rows); err != nil || code != cli.ExitNotAllowed || len(rows) != 2 || len(rows[1].Report.Firewalls) != 1 || len(rows[1].Report.Firewalls[0].Planned) != 1 {
		t.Fatalf("batch JSON: %d %v %s", code, err, diag)
	}
	modified := rows[1].Report.Firewalls[0].Planned[0]
	added := modified.AddedMembers["source"]
	if modified.Kind != "modify" || modified.Original == nil || modified.Rule.Rule != modified.Original.Rule || len(modified.Original.Source) != 1 || len(modified.Rule.Source) != 2 || len(added) != 1 || !slices.Equal(added[0].Values, []string{"10.0.0.6"}) {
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
		Planned []report.PlannedRule `json:"planned_rules"`
	}
	if err := json.Unmarshal(resultJSON(t, "block", out), &rows); err != nil || code != cli.ExitNotAllowed || len(rows) != 1 || len(rows[0].Planned) != 1 {
		t.Fatalf("missing anchor JSON: %v %d %s", err, code, diag)
	}
	pr := rows[0].Planned[0]
	if pr.Anchor == nil || pr.Before != pr.Anchor.Rule || pr.Anchor.Name != "web-in" || len(pr.Anchor.Destination) != 1 || pr.Anchor.Destination[0].Name != "group-11" {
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
		if code != cli.ExitNotAllowed || len(pr.Anchor.ConfigLines) == 0 || anchor < 0 || anchor >= planned || strings.Count(out, native) != 1 ||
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
		for _, flags := range [][]string{nil, {"-v"}, {"--format", "markdown"}, {"--format", "markdown", "-v"}} {
			args := []string{"search", fixtureDeviceConfig, path, "--src", src, "--dst", "203.0.113.208", "--service", "tcp/80", "--timezone", "UTC"}
			code, out, diag := run(t, "", append(args, flags...)...)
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
			beforeFields := strings.Contains(out, "修改前源地址：10.0.0.5")
			if code != cli.ExitNotAllowed || strings.Count(out, want) != 1 || beforeFields != slices.Contains(flags, "-v") ||
				!strings.Contains(out, "新增源地址成员：") || !strings.Contains(out, `  no src-addr "Host_10.0.0.6"`) {
				t.Fatalf("extension %s %v: %d %s%s", src, flags, code, out, diag)
			}
		}
	}
}
