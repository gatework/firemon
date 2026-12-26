package cli_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/gatework/firemon/internal/cli"
	"github.com/gatework/firemon/inventory"
)

func TestMigrationOutputLevels(t *testing.T) {
	t.Parallel()
	env, id := importFirewallFiles(t, "edge", paloaltoConf)
	args := []string{"migrate", "--snapshot", id, "--to", "hillstone"}
	output := func(extra ...string) string {
		t.Helper()
		code, out, diag := runEnv(t, env, "", append(args, extra...)...)
		if code != cli.ExitUndecided || diag != "" {
			t.Fatalf("%v: exit %d, stderr %q", extra, code, diag)
		}
		return out
	}
	dir := t.TempDir()
	var full struct {
		Commands []string
		Source   inventory.Device `json:"source_device"`
		Readback string           `json:"readback_fingerprint"`
	}
	if err := json.Unmarshal(resultJSON(t, "migrate", output("--out", dir, "--json")), &full); err != nil || len(full.Commands) == 0 || full.Readback == "" ||
		full.Source.Name != "lab-pa1" || full.Source.Evidence.SnapshotID != id || full.Source.Evidence.Fingerprint == "" {
		t.Fatalf("incomplete JSON migration: %v", err)
	}
	short, detailed, script := output(), output("-v"), output("-vv")
	if !strings.Contains(short, "需人工复核") || !strings.Contains(short, full.Source.Label()+"（paloalto） → 目标厂商 hillstone") ||
		strings.Contains(short, full.Readback) || !strings.Contains(short, "static-web、dnat-web、snat-out") || !strings.Contains(short, "web-in → 2") || strings.Contains(short, "\n命令：") {
		t.Errorf("unexpected summary: %s", short)
	}
	if !strings.Contains(detailed, "■ 无法翻译") || !strings.Contains(detailed, "■ 近似") || strings.Contains(detailed, "\n命令：") ||
		!strings.Contains(detailed, id) || !strings.Contains(detailed, "迁移草案本地解析指纹 "+full.Readback) {
		t.Errorf("unexpected detailed report: %s", detailed)
	}
	commands := strings.Join(full.Commands, "\n") + "\n"
	if script != detailed+"\n命令：\n"+commands {
		t.Error("-vv did not append the complete command sequence")
	}
	for name, want := range map[string]string{"report.txt": detailed, "commands.txt": commands} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(got) != want {
			t.Errorf("%s differs from the full output: %v", name, err)
		}
	}
}

func TestMigrationMappingTemplate(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "mapping.yaml")
	args := []string{"migrate", fixtureDeviceConfig, paloaltoConf, "--to", "hillstone", "--template", path}
	for _, conflict := range []string{"--mapping", "--out"} {
		code, _, diag := run(t, "", append(args, conflict, path)...)
		if code != cli.ExitUsage || !strings.Contains(diag, "--template") {
			t.Fatalf("conflicting %s: %d %s", conflict, code, diag)
		}
	}
	code, out, diag := run(t, "", append(args, "--format", "json")...)
	var result struct {
		Path string `json:"mapping_file"`
	}
	if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "migrate", out), &result) != nil || result.Path != path {
		t.Errorf("mapping template: %d %s %s", code, out, diag)
	}
	if code, _, diag := run(t, "", args...); code != cli.ExitUsage || !strings.Contains(diag, "已存在") {
		t.Errorf("existing mapping template: %d %s", code, diag)
	}

}

// TestAccept_Matrix is the CLI acceptance matrix from the functional test
// of round 9: every case fixes the exit code, a line the operator must
// see and, where it matters, a line that must not appear. Fixtures only;
// the same commands were run on the private corpus.
func TestAccept_Matrix(t *testing.T) {
	t.Parallel()
	hs := []string{fixtureDeviceConfig, hillstoneConf}
	cases := []struct {
		name  string
		args  []string
		code  int
		want  string
		never string
	}{
		// Verdicts and the exit code contract.
		{"full match", []string{"search", "--src", "203.0.113.9", "--dst", "172.16.0.10", "--service", "tcp/80"}, cli.ExitOK, "结论：无需变更。当前配置已放通申请流量", ""},
		{"deny needs a rule before it", []string{"search", "-v", "--src", "203.0.113.9", "--dst", "10.0.0.5", "--service", "tcp/80", "--override-deny"}, cli.ExitFindings, "新策略排在拒绝策略 3 之前", ""},
		{"range source, default deny", []string{"search", "--no-design", "--src", "10.0.0.5-10.0.0.9", "--dst", "203.0.113.208", "--service", "tcp/80"}, cli.ExitFindings, "默认拒绝", ""},
		{"undecided without design", []string{"search", "--src", "10.0.0.5", "--dst", "203.0.113.208", "--service", "tcp/443", "--no-design"}, cli.ExitUndecided, "需确认", ""},
		{"undecided settled by a plan", []string{"search", "-v", "--src", "10.0.0.5", "--dst", "203.0.113.208", "--service", "tcp/443"}, cli.ExitFindings, "由已验证的方案确保放通", "结论：需确认"},
		{"time-bound hit", []string{"search", "-v", "--src", "10.0.0.5", "--dst", "203.0.113.208", "--service", "tcp/22", "--at", "2026-11-20T10:00:00+08:00", "--timezone", "Asia/Shanghai"}, cli.ExitOK, "expire-time 12/31/2026 23:59:59", "拟议变更"},
		{"NAT translates to the packet family", []string{"search", "-v", "--src", "10.0.0.5", "--dst", "203.0.113.208", "--service", "tcp/443"}, cli.ExitFindings, "源 NAT 1", "2001:db8:1::2"},
		{"protocol number reads as ip/N", []string{"search", "--src", "10.0.0.5", "--dst", "172.16.0.10", "--service", "proto/47", "--no-design"}, cli.ExitFindings, "172.16.0.10 ip/47", ""},
		// ADR 0017: flows, full planned rules, premises and input hints.
		{"each source is a flow", []string{"search", "--no-design", "--src", "10.0.0.5,10.0.0.6", "--dst", "203.0.113.208", "--service", "tcp/80"}, cli.ExitFindings, "10.0.0.6 → 203.0.113.208 tcp/80", ""},
		{"a new rule is written in full", []string{"search", "-v", "--src", "203.0.113.9", "--dst", "10.0.0.5", "--service", "tcp/80", "--override-deny"}, cli.ExitFindings, "区域：untrust → trust", ""},
		{"an unknown criterion stays undecided in strict and default readings", []string{"search", "--strict", "--src", "10.0.0.5", "--dst", "203.0.113.208", "--service", "tcp/443", "--no-design"}, cli.ExitUndecided, "需确认", ""},
		{"a network address as host is flagged", []string{"search", "--src", "10.0.0.0", "--dst", "203.0.113.208", "--service", "tcp/80", "--no-design"}, cli.ExitFindings, "若指网段请写掩码", ""},
		{"full-width input", []string{"search", "--src", "１０．０．０．５", "--dst", "203.0.113.208", "--service", "tcp/80", "--no-design"}, cli.ExitFindings, "默认拒绝", "无法识别"},
		// Input that is not answered rather than answered in part.
		{"unknown application", []string{"search", "--src", "10.0.0.5", "--dst", "172.16.0.10", "--service", "app:nosuch"}, cli.ExitUsage, "未知应用", ""},
		{"port zero", []string{"search", "--src", "10.0.0.5", "--dst", "172.16.0.10", "--service", "tcp/0"}, cli.ExitUsage, "无法识别", "已忽略"},
		{"unreadable source", []string{"search", "--src", "bogus", "--dst", "172.16.0.10", "--service", "tcp/443"}, cli.ExitUsage, "无法识别", "已忽略"},
		{"IPv4 to IPv6", []string{"search", "--src", "10.0.0.5", "--dst", "2001:db8::1", "--service", "tcp/443"}, cli.ExitUsage, "", ""},
		// NAT and ACL decisions describe the whole request.
		{"publication with existing ACL needs only NAT", []string{"search", "--src", "203.0.113.9", "--dst", "172.16.0.10", "--service", "tcp/8080", "--nat", "dnat", "--nat-ip", "198.51.100.82", "--nat-port", "9000"}, cli.ExitFindings, "新增 1 条 NAT", ""},
		{"publication needs a public address", []string{"search", "--src", "203.0.113.9", "--dst", "172.16.0.120", "--service", "tcp/8080", "--nat", "dnat"}, cli.ExitUndecided, "172.16.0.120 缺少可用公网地址，请用 --nat-ip 指定", "结论：需要新增策略"},
		{"occupied publication needs review", []string{"search", "--format", "markdown", "--src", "203.0.113.9", "--dst", "172.16.0.120", "--service", "tcp/8080", "--nat", "dnat", "--nat-ip", "198.51.100.80", "--nat-port", "80"}, cli.ExitUndecided, "198.51.100.80 tcp/80 已发布到 172.16.0.10，请核对 --nat-ip 或 --nat-port", "**结论**：需要新增策略"},
		// NAT both ways.
		{"published server", []string{"nat", "--ip", "172.16.0.10"}, cli.ExitOK, "198.51.100.80 tcp/80,tcp/8080 → 172.16.0.10 tcp/8080", "tcp/0"},
		{"public address", []string{"nat", "--ip", "198.51.100.80"}, cli.ExitOK, "公网 DNAT", ""},
		{"static mapping", []string{"nat", "--ip", "198.51.100.10"}, cli.ExitOK, "198.51.100.10 → 172.16.0.11", ""},
		// Usage.
		{"usage relations in Chinese", []string{"usage", "--addr", "172.16.0.10"}, cli.ExitOK, "包含所查地址", "superset"},
		// Library reasons, in Chinese.
		{"parse", []string{"parse", "-v"}, cli.ExitOK, "按应用匹配", ""},
		{"audit", []string{"audit"}, cli.ExitOK, "", ""},
		{"converge", []string{"converge"}, cli.ExitOK, "", ""},
		// Errors that say what is missing.
		{"migrate without target", []string{"migrate"}, cli.ExitUsage, "", ""},
	}
	english := regexp.MustCompile(`\b[a-z]{2,} [a-z]{2,} [a-z]{2,}\b`) // a phrase left untranslated
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			code, out, errOut := run(t, "", append(c.args, hs...)...)
			all := out + errOut
			if code != c.code {
				t.Fatalf("exit %d, want %d\n%s", code, c.code, all)
			}
			if c.want != "" && !strings.Contains(all, c.want) {
				t.Fatalf("missing %q\n%s", c.want, all)
			}
			if c.never != "" && strings.Contains(all, c.never) {
				t.Fatalf("unexpected %q\n%s", c.never, all)
			}
			for line := range strings.SplitSeq(all, "\n") {
				if isCommand(line) || strings.Contains(line, "firemon ") {
					continue
				}
				if m := english.FindString(line); m != "" {
					t.Errorf("English left in %q", line)
				}
			}
		})
	}
}

// isCommand reports a device command line, which stays in the vendor's
// language.
func isCommand(line string) bool {
	if strings.HasPrefix(line, "    ") {
		return true // a script block: device syntax
	}
	trimmed := strings.TrimSpace(line)
	for _, p := range []string{"address ", "rule id", "action ", "src-", "dst-", "service ", "service-rule ", "name ", "description ", "log ", "exit", "no ", "ip ", "set ", "delete "} {
		if strings.HasPrefix(trimmed, p) {
			return true
		}
	}
	return false
}

// Status describes the current rules. NeedsReview describes the whole ticket,
// including whether a verified plan settles the undecided traffic.
func TestAccept_JSONAgreesWithExit(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		args        []string
		code        int
		status      string
		disposition string
	}{
		{[]string{"--src", "203.0.113.9", "--dst", "172.16.0.10", "--service", "tcp/80"}, cli.ExitOK, "full-match", "no_change"},
		{[]string{"--src", "10.0.0.5", "--dst", "203.0.113.208", "--service", "tcp/443", "--no-design"}, cli.ExitUndecided, "indeterminate", "review_required"},
		{[]string{"--src", "10.0.0.5", "--dst", "203.0.113.208", "--service", "tcp/443"}, cli.ExitFindings, "indeterminate", "verified_change"},
		{[]string{"--src", "203.0.113.9", "--dst", "10.0.0.5", "--service", "tcp/80", "--no-design"}, cli.ExitFindings, "blocked", "change_required"},
	} {
		code, out, errOut := run(t, "", append([]string{"search", "--json", fixtureDeviceConfig, hillstoneConf}, c.args...)...)
		var rep struct {
			Status       string            `json:"status"`
			Disposition  string            `json:"disposition"`
			ReviewReason string            `json:"review_reason"`
			Firewalls    []json.RawMessage `json:"firewalls"`
			NeedsReview  *bool             `json:"needs_review"`
		}
		if err := json.Unmarshal(resultJSON(t, "search", out), &rep); err != nil {
			t.Fatalf("%v: %v\n%s%s", c.args, err, out, errOut)
		}
		if code != c.code || rep.Status != c.status || rep.Disposition != c.disposition || (rep.ReviewReason != "") != (code == cli.ExitUndecided) || rep.Firewalls == nil || rep.NeedsReview == nil || *rep.NeedsReview != (code == cli.ExitUndecided) {
			t.Fatalf("%v: exit %d status %q needs_review %v, want %d %q", c.args, code, rep.Status, rep.NeedsReview, c.code, c.status)
		}
	}
}

// Only the inventory records that both ends are on the same side. A raw
// backup by itself cannot distinguish that from a missing route.
func TestAccept_PathEvidence(t *testing.T) {
	t.Parallel()
	env, id, inv := fleet(t)
	traffic := []string{"search", "--src", "10.0.0.5", "--service", "tcp/443", "--no-design"}
	for _, tc := range []struct {
		source                             []string
		exit                               int
		destination, status, verdict, clue string
	}{
		{[]string{fixtureDeviceConfig, paloaltoConf}, cli.ExitUndecided, "10.0.0.9", "no-firewall", "需确认", "路由"},
		{[]string{fixtureDeviceConfig, paloaltoConf}, cli.ExitUndecided, "10.0.0.9,203.0.113.9", "full-match", "需确认", "路由"},
		{[]string{"--snapshot", id, "--topology", inv}, cli.ExitOK, "10.0.0.9", "no-firewall", "无需策略", "trust"},
	} {
		for _, format := range [][]string{nil, {"-v"}, {"-vv"}, {"--format", "markdown"}, {"--json"}} {
			args := append(append(traffic, "--dst", tc.destination), tc.source...)
			which := env
			if slices.Contains(tc.source, fixtureDeviceConfig) {
				which = nil
			}
			code, out, stderr := runEnv(t, which, "", append(args, format...)...)
			if code != tc.exit || stderr != "" {
				t.Errorf("%v %v: exit %d, stderr %q", tc.source, format, code, stderr)
				continue
			}
			if len(format) != 0 && format[0] == "--json" {
				var result struct {
					Status      string
					NeedsReview *bool `json:"needs_review"`
				}
				if err := json.Unmarshal(resultJSON(t, "search", out), &result); err != nil || result.Status != tc.status || result.NeedsReview == nil || *result.NeedsReview != (code == cli.ExitUndecided) {
					t.Errorf("%v: status %s needs_review %v: %v", tc.source, result.Status, result.NeedsReview, err)
				}
				continue
			}
			first, _, _ := strings.Cut(out, "\n")
			detail := slices.Contains(format, "-v") || slices.Contains(format, "-vv")
			if !strings.Contains(first, "："+tc.verdict) || (detail && !strings.Contains(out, tc.clue)) || (!detail && tc.status == "no-firewall" && strings.Contains(out, "trust")) || (code == cli.ExitUndecided && strings.Contains(out, "无需策略")) {
				t.Errorf("%v %v: %s", tc.source, format, out)
			}
		}
	}
}

func TestAccept_BatchPathEvidence(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "tickets.csv")
	if err := os.WriteFile(path, []byte("T1,10.0.0.5,10.0.0.9,tcp/443\nT2,192.0.2.7,10.0.0.9,tcp/443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"search", fixtureDeviceConfig, paloaltoConf, "--file", path, "--no-design"}
	for _, opts := range [][]string{nil, {"-v"}, {"--format", "markdown"}} {
		code, out, stderr := run(t, "", append(args, opts...)...)
		if code != cli.ExitUndecided || strings.Count(out, "需确认") < 2 || strings.Contains(out, "无需策略") || strings.Contains(out, "无需变更") {
			t.Errorf("%v: exit %d, %s%s", opts, code, out, stderr)
		}
	}
	code, out, stderr := run(t, "", append(args, "--json")...)
	var result []struct {
		Report struct {
			NeedsReview *bool `json:"needs_review"`
		}
	}
	if err := json.Unmarshal(resultJSON(t, "search", out), &result); err != nil || code != cli.ExitUndecided || len(result) != 2 ||
		result[0].Report.NeedsReview == nil || !*result[0].Report.NeedsReview || result[1].Report.NeedsReview == nil || *result[1].Report.NeedsReview {
		t.Errorf("batch: exit %d, needs_review missing or wrong: %v %s", code, err, stderr)
	}
}

// A partial first row can supply a verified change to the next row. The
// approval covers the device changes, while the original order stays open.
func TestAccept_BatchPartialPlan(t *testing.T) {
	t.Parallel()
	env, id, inv := fleet(t)
	path := filepath.Join(t.TempDir(), "tickets.csv")
	const rows = `T1,"10.0.5.1,172.31.0.9",203.0.113.208,udp/53
T2,10.0.5.1,203.0.113.208,udp/53
T3,10.0.5.2,203.0.113.208,udp/53
`
	if err := os.WriteFile(path, []byte(rows), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	args := []string{"search", "--file", path, "--snapshot", id, "--topology", inv}
	code, out, stderr := runEnv(t, env, "", slices.Concat(args, []string{"--json", "--plan-out", dir})...)
	var got []struct {
		DependsOn []string `json:"depends_on"`
		Report    struct {
			NeedsReview bool `json:"needs_review"`
			Status      string
			WorkOrder   string `json:"work_order"`
			Firewalls   []struct {
				Artifact          string
				Scripts           []struct{ Commands, Rollback []string }
				ScriptTicketLines []int `json:"script_ticket_lines"`
			}
		}
	}
	if err := json.Unmarshal(resultJSON(t, "search", out), &got); err != nil || code != cli.ExitUndecided || len(got) != 3 {
		t.Fatalf("batch: exit %d, %v %s", code, err, stderr)
	}
	for i, row := range got {
		if row.Report.NeedsReview != (i == 0) || len(row.Report.Firewalls) != 1 || row.Report.WorkOrder != "" {
			t.Fatalf("row %d: unexpected scope or work order: %+v", i+1, row.Report)
		}
	}
	if got[1].Report.Status != "full-match" || !slices.Equal(got[1].DependsOn, []string{"T1"}) {
		t.Fatalf("second row did not use verified T1 access: %+v", got[1])
	}
	fw := got[0].Report.Firewalls[0]
	if fw.Artifact == "" || !slices.Equal(fw.ScriptTicketLines, []int{1, 3}) || len(fw.Scripts) != 1 ||
		len(got[1].Report.Firewalls[0].Scripts)+len(got[2].Report.Firewalls[0].Scripts) != 0 {
		t.Fatalf("expected a single device script for rows 1 and 3: %+v", fw)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(fw.Artifact) || filepath.Ext(fw.Artifact) != ".json" {
		t.Fatalf("partial batch export: %v, %v", entries, err)
	}
	code, shown, diag := runEnv(t, env, "", "change", "--show", fw.Artifact)
	if code != cli.ExitOK {
		t.Fatalf("reading partial approval: exit %d: %s", code, diag)
	}
	checkSegmentHandoff(t, env, fw.Artifact)
	for _, format := range []string{"text", "markdown"} {
		code, text, diag := runEnv(t, env, "", slices.Concat(args, []string{"--format", format})...)
		if code != cli.ExitUndecided {
			t.Fatalf("%s: exit %d: %s", format, code, diag)
		}
		for _, lines := range [][]string{fw.Scripts[0].Commands, fw.Scripts[0].Rollback} {
			pad := ""
			if format == "text" {
				pad = "    "
			}
			block := expectedNativeText(lines, pad)
			raw := strings.Join(lines, "\n")
			if len(lines) == 0 || strings.Count(text, "\n"+block) != 1 || !strings.Contains(shown, "\n"+raw+"\n") ||
				strings.Contains(raw, "172.31.0.9") {
				t.Fatalf("%s: merged command block differs from the reviewed device scope", format)
			}
		}
	}
}

// A publication is located using the IP and port the clients send to.
func TestAccept_PublishedFlow(t *testing.T) {
	t.Parallel()
	args := []string{"search", "--json", fixtureDeviceConfig, hillstoneConf, "--src", "203.0.113.9", "--dst", "172.16.0.10",
		"--service", "tcp/8080", "--nat", "dnat", "--nat-port", "80"}
	for _, target := range [][]string{nil, {"--nat-ip", "198.51.100.80"}} {
		code, out, stderr := run(t, "", append(args, target...)...)
		var r struct {
			Flows []struct {
				Dst, Service, Status string
				Hops                 []struct {
					Decisions []struct {
						RuleID string `json:"rule_id"`
					}
				}
			}
			NeedsReview *bool `json:"needs_review"`
		}
		if err := json.Unmarshal(resultJSON(t, "search", out), &r); err != nil || code != cli.ExitOK || r.NeedsReview == nil || *r.NeedsReview || len(r.Flows) != 1 ||
			r.Flows[0].Dst != "198.51.100.80" || r.Flows[0].Service != "tcp/80" || r.Flows[0].Status != "allowed" || len(r.Flows[0].Hops) != 1 ||
			len(r.Flows[0].Hops[0].Decisions) != 1 || r.Flows[0].Hops[0].Decisions[0].RuleID != "1" {
			t.Fatalf("published flow: exit %d, flows %+v, needs_review %v, %v %s", code, r.Flows, r.NeedsReview, err, stderr)
		}
	}
}

// The existing server ACL permits the backend, while a new public port
// still needs its verified publication rule before a client can use it.
func TestAccept_NewPublication(t *testing.T) {
	t.Parallel()
	args := []string{"search", fixtureDeviceConfig, hillstoneConf, "--host", "192.0.2.88",
		"--src", "203.0.113.9", "--dst", "172.16.0.10", "--service", "tcp/8080", "--nat", "dnat", "--nat-ip", "198.51.100.82", "--nat-port", "9000"}
	dir := t.TempDir()
	code, out, stderr := run(t, "", append(args, "--json", "--plan-out", dir)...)
	var got struct {
		NeedsReview *bool `json:"needs_review"`
		Flows       []struct {
			Dst, Service, Status string
			Hops                 []json.RawMessage
			Publication          struct {
				Backend, Service string
				PlanStatus       string `json:"plan_status"`
				BackendHops      []struct {
					Decisions []struct {
						RuleID  string `json:"rule_id"`
						Outcome string
					}
				} `json:"backend_hops"`
			}
		}
		Firewalls []struct {
			Counts struct {
				NeedChange int `json:"need_change"`
			} `json:"flow_counts"`
			Plan     struct{ Verified bool }
			Artifact string
		}
	}
	if err := json.Unmarshal(resultJSON(t, "search", out), &got); err != nil || code != cli.ExitFindings || got.NeedsReview == nil || *got.NeedsReview || len(got.Flows) != 1 || len(got.Firewalls) != 1 {
		t.Fatalf("publication: exit %d, %v %s", code, err, stderr)
	}
	f := got.Flows[0]
	if f.Dst != "198.51.100.82" || f.Service != "tcp/9000" || f.Status != "need-change" || len(f.Hops) != 0 ||
		f.Publication.Backend != "172.16.0.10" || f.Publication.Service != "tcp/8080" || f.Publication.PlanStatus != "added" ||
		len(f.Publication.BackendHops) != 1 || len(f.Publication.BackendHops[0].Decisions) != 1 || f.Publication.BackendHops[0].Decisions[0].RuleID != "1" ||
		f.Publication.BackendHops[0].Decisions[0].Outcome != "permit" {
		t.Fatalf("public flow and backend evidence: %+v", f)
	}
	fw := got.Firewalls[0]
	if _, err := os.Stat(fw.Artifact); err != nil || filepath.Dir(fw.Artifact) != dir || !fw.Plan.Verified || fw.Counts.NeedChange != 1 {
		t.Fatalf("verified publication artifact: %+v, %v", fw, err)
	}
	for _, opts := range [][]string{nil, {"-v"}, {"-vv"}, {"--format", "markdown"}, {"--format", "markdown", "-vv"}} {
		code, out, stderr := run(t, "", append(args, opts...)...)
		if code != cli.ExitFindings {
			t.Fatalf("%v: exit %d %s", opts, code, stderr)
		}
		for _, want := range []string{"198.51.100.82 tcp/9000", "待新增 NAT", "172.16.0.10 tcp/8080"} {
			if !strings.Contains(out, want) {
				t.Errorf("%v missing %q: %s", opts, want, out)
			}
		}
		if strings.Count(out, "回退命令：lab-fw1") != 1 {
			t.Errorf("%v: unexpected command detail level: %s", opts, out)
		}
	}
}

func TestAccept_BriefPremises(t *testing.T) {
	t.Parallel()
	config, err := os.ReadFile(paloaltoConf)
	if err != nil {
		t.Fatal(err)
	}
	const rule = `set rulebase security rules "Allow updates" `
	raw := strings.Replace(string(config), rule+"action allow", rule+"action deny\n"+rule+"source-user alice\n"+rule+"category finance", 1)
	path := filepath.Join(t.TempDir(), "premises.conf")
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, stderr := run(t, "", "search", fixtureDeviceConfig, path, "--src", "10.0.0.5", "--dst", "203.0.113.9", "--service", "tcp/443", "--no-design")
	_, after, ok := strings.Cut(out, "前提：")
	line, _, _ := strings.Cut(after, "\n")
	if code != cli.ExitOK || !ok {
		t.Fatalf("exit %d: %s%s", code, out, stderr)
	}
	for _, category := range []string{"应用", "用户", "URL 分类", "域名"} {
		if !strings.Contains(line, category) {
			t.Errorf("missing %s in %s", category, line)
		}
	}
}

// TestAccept_DeviceTimezone: with no time zone chosen, a PAN-OS
// configuration is read in the zone it sets for the device; a chosen one
// still wins.
func TestAccept_DeviceTimezone(t *testing.T) {
	t.Parallel()
	path := t.TempDir() + "/pa.conf"
	conf := strings.Repeat("# backup\n", 8192) + "set deviceconfig system hostname pa\n" +
		"set deviceconfig system timezone Asia/Tokyo\n" +
		"set address x description \"quoted text\nset deviceconfig system timezone UTC\nend\"\n"
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	zone := func(args ...string) string {
		_, out, errOut := run(t, "", append([]string{"parse", "--dump", "--device-config", path}, args...)...)
		var cfg struct {
			TimeZone string `json:"time_zone"`
		}
		if err := json.Unmarshal(resultJSON(t, "parse", out), &cfg); err != nil {
			t.Fatalf("%v\n%s%s", err, out, errOut)
		}
		return cfg.TimeZone
	}
	if got := zone(); got != "Asia/Tokyo" {
		t.Errorf("device zone %q, want Asia/Tokyo", got)
	}
	if got := zone("--timezone", "UTC"); got != "UTC" {
		t.Errorf("chosen zone %q, want UTC", got)
	}
}

func TestAccept_FlowAcrossZonePairs(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ config, src, dst, permit, denied string }{
		{hillstoneConf, "10.0.0.0/7", "172.16.0.10", "untrust → dmz", "trust → dmz"},
		{paloaltoConf, "10.0.0.15", "172.16.0.0/23", "trust → untrust", "trust → dmz"},
	} {
		args := []string{"search", fixtureDeviceConfig, tc.config, "--src", tc.src, "--dst", tc.dst, "--service", "80", "--no-design"}
		for _, flags := range [][]string{nil, {"-vv"}, {"--format", "markdown"}, {"--format", "markdown", "-vv"}} {
			code, out, diag := run(t, "", append(args, flags...)...)
			if code != cli.ExitFindings || diag != "" {
				t.Fatalf("%s %v: exit %d, %s", tc.config, flags, code, diag)
			}
			if !slices.Contains(flags, "-vv") {
				if !strings.Contains(out, "部分放通、部分拒绝") || !strings.Contains(out, tc.permit) || !strings.Contains(out, "放通策略 ·") {
					t.Errorf("business decision for %s %v: %s", tc.config, flags, out)
				}
				continue
			}
			for _, want := range []struct{ pair, action string }{{tc.permit, "放通"}, {tc.denied, "默认拒绝"}} {
				if !regexp.MustCompile(regexp.QuoteMeta(want.pair) + "[^\\n]*" + want.action).MatchString(out) {
					t.Errorf("%s %v: missing %s with %s in %s", tc.config, flags, want.pair, want.action, out)
				}
			}
		}
	}
}

// Two endpoints from the same prefix can cross a firewall in either direction.
func TestAccept_EqualNetworksKeepFlow(t *testing.T) {
	t.Parallel()
	code, out, diag := run(t, "", "search", fixtureDeviceConfig, hillstoneConf, "--src", "10.0.0.0/7", "--dst", "10.0.0.0/7", "--service", "80", "--no-design", "--json")
	var r struct {
		Pending []struct{ Src, Dst, Service, Reason string } `json:"pending_scopes"`
		Flows   []struct {
			Hops []struct {
				From, To  string
				Decisions []struct{ From, To, Outcome string }
			}
		}
	}
	if err := json.Unmarshal(resultJSON(t, "search", out), &r); err != nil || code != cli.ExitUndecided || len(r.Flows) != 1 || len(r.Flows[0].Hops) != 1 {
		t.Fatalf("wanted one flow through one member, exit %d, %v, %s", code, err, diag)
	}
	// The route toward the rest of 10/8 forwards out of the trust interface.
	// The connected destination and the WAN-to-WAN pair lack path evidence.
	pending := map[[2]string]bool{}
	for _, scope := range r.Pending {
		if scope.Service == "tcp/80" && scope.Reason == "unlocated_path" {
			pending[[2]string{scope.Src, scope.Dst}] = true
		}
	}
	if len(r.Pending) != 3 || !pending[[2]string{"10.0.0.0/24", "10.0.0.0/24"}] ||
		!pending[[2]string{"10.0.1.0-10.255.255.255", "10.0.0.0/24"}] || !pending[[2]string{"11.0.0.0/8", "11.0.0.0/8"}] {
		t.Fatalf("missing same-side coverage gaps: %+v", r.Pending)
	}
	h := r.Flows[0].Hops[0]
	outcomes := map[[3]string]bool{}
	for _, d := range h.Decisions {
		outcomes[[3]string{d.From, d.To, d.Outcome}] = true
	}
	if h.From != "" || h.To != "" || !outcomes[[3]string{"untrust", "trust", "deny"}] ||
		!outcomes[[3]string{"untrust", "trust", "default-deny"}] || !outcomes[[3]string{"trust", "untrust", "default-deny"}] {
		t.Errorf("decisions must retain their zone-specific outcomes: %+v", h)
	}
}

func TestNATLookupReportsOtherRoutingContexts(t *testing.T) {
	t.Parallel()
	base, err := os.ReadFile(paloaltoConf)
	if err != nil {
		t.Fatal(err)
	}
	config := strings.Replace(string(base), "default interface [ ethernet1/1 ethernet1/2 ethernet1/3.100 ]",
		"default interface [ ethernet1/1 ethernet1/3.100 ]", 1)
	config = strings.Replace(config, "test interface [ ]", "test interface ethernet1/2", 1)
	path := filepath.Join(t.TempDir(), "tenant.conf")
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"nat", fixtureDeviceConfig, path, "--ip", "10.0.0.20", "--service", "tcp/443", "-v"}
	code, out, diag := run(t, "", args...)
	if code != cli.ExitUndecided || !strings.Contains(out, "已核查虚拟路由器 default、test") {
		t.Fatalf("routing context guidance missing: exit %d, %s %s", code, out, diag)
	}
	code, out, diag = run(t, "", append(args, "--json")...)
	var rows []struct {
		Checked []string `json:"virtual_routers_checked"`
		Entries []struct {
			VR string `json:"virtual_router"`
		} `json:"entries"`
	}
	if code != cli.ExitUndecided || json.Unmarshal(natSection(t, out, "candidates"), &rows) != nil || len(rows) != 1 ||
		!slices.Equal(rows[0].Checked, []string{"default", "test"}) || len(rows[0].Entries) != 1 || rows[0].Entries[0].VR != "test" {
		t.Fatalf("routing context evidence missing: exit %d, %s %s", code, out, diag)
	}
	for _, vr := range []string{"default", "test", "absent"} {
		code, out, diag = run(t, "", append(args, "--virtual-router", vr)...)
		if vr == "absent" {
			if code != cli.ExitUsage || !strings.Contains(diag, vr) {
				t.Fatalf("%s: %d %s%s", vr, code, out, diag)
			}
			continue
		}
		wantCode := cli.ExitOK
		if vr == "test" {
			wantCode = cli.ExitUndecided
		}
		if code != wantCode || strings.Contains(out, "NAT 规则 snat-out") != (vr == "test") {
			t.Fatalf("wrong lookup scope %s: %d %s%s", vr, code, out, diag)
		}
	}
}

func TestSearchFlowMatrixRetainsWholeTicket(t *testing.T) {
	t.Parallel()
	var srcs, dsts []string
	for i := range 9 {
		s := fmt.Sprintf("10.0.0.%d", 10+i)
		if i < 4 {
			s = fmt.Sprintf("203.0.113.%d", 10+i)
		}
		srcs = append(srcs, s)
	}
	for i := range 8 {
		dsts = append(dsts, fmt.Sprintf("172.16.0.%d", 20+i))
	}
	args := []string{"search", "--device-config", hillstoneConf, "--src", strings.Join(srcs, ","), "--dst", strings.Join(dsts, ","), "--service", "tcp/80", "--no-design"}
	type flow struct{ Src, Dst, Status string }
	var whole, matches, resolutions json.RawMessage
	for page := range 4 {
		extra := []string{"--json"}
		if page > 0 {
			extra = append(extra, "--flow-page", strconv.Itoa(page))
		}
		code, out, diag := run(t, "", append(args, extra...)...)
		var result struct {
			Disposition string
			Flows       json.RawMessage
			Firewalls   json.RawMessage
			Resolutions json.RawMessage
			Matrix      struct {
				Pairs       int `json:"combinations"`
				Summary     int `json:"summary_items"`
				Pages, Page int
				Aggregated  bool
				First       int `json:"first_item"`
				Items       []flow
			} `json:"flow_matrix"`
		}
		if err := json.Unmarshal(resultJSON(t, "search", out), &result); err != nil {
			t.Fatal(err)
		}
		m := result.Matrix
		if code != cli.ExitFindings || diag != "" || result.Disposition != "change_required" || m.Pairs != 72 || m.Pages != 2 || m.Page != page || !m.Aggregated || m.Summary != 1 {
			t.Fatalf("page %d: exit %d, disposition %s, matrix %+v, stderr %s", page, code, result.Disposition, m, diag)
		}
		if page == 0 {
			whole, matches, resolutions = result.Flows, result.Firewalls, result.Resolutions
		}
		if string(result.Flows) != string(whole) || string(result.Firewalls) != string(matches) || len(result.Resolutions) == 0 ||
			string(result.Resolutions) != string(resolutions) || len(m.Items) != []int{0, 64, 8, 0}[page] {
			t.Fatalf("page %d: changed whole-ticket summary or unexpected length %d", page, len(m.Items))
		}
		for i, f := range m.Items {
			j := (page-1)*64 + i
			want := "need-change"
			if j < 32 {
				want = "allowed"
			}
			if m.First != (page-1)*64+1 || f.Src != srcs[j/8] || f.Dst != dsts[j%8] || f.Status != want {
				t.Fatalf("page %d, row %d: %+v", page, i, f)
			}
		}
	}
}
