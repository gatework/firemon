package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/firemon/internal/cli"
)

const (
	hillstoneConf = "../../vendors/hillstone/testdata/basic.conf"
	paloaltoConf  = "../../vendors/paloalto/testdata/basic.conf"
)

func run(t *testing.T, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	return runEnv(t, nil, stdin, args...)
}

// runEnv runs with an environment; the settings file is never the user's.
func runEnv(t *testing.T, env map[string]string, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	settings := t.TempDir() + "/settings.yaml"
	if err := os.WriteFile(settings, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	var out, errw bytes.Buffer
	code = cli.Run(t.Context(), args, cli.Deps{
		Stdin: strings.NewReader(stdin), Environ: env, Stdout: &out, Stderr: &errw,
		Getenv: func(k string) string {
			if v, ok := env[k]; ok {
				return v
			}
			if k == "FIREMON_CONFIG" {
				return settings
			}
			return ""
		},
		Now: func() time.Time { return time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC) },
	})
	return code, out.String(), errw.String()
}

func TestRun(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		args []string
		code int
		want string
	}{
		{"parse", []string{"parse", "--vendor", "hillstone", "--config", hillstoneConf}, cli.ExitOK, "策略                5"},
		{"query allowed", []string{"search", "--vendor", "hillstone", "--config", hillstoneConf, "--timezone", "UTC",
			"--src", "198.51.100.9", "--dst", "172.16.0.10", "--service", "tcp/443"}, cli.ExitOK, "结论：无需变更。当前配置已放通申请流量"},
		{"query denied", []string{"search", "--vendor", "paloalto", "--config", paloaltoConf,
			"--src", "192.0.2.7", "--dst", "10.0.0.9", "--service", "tcp/443"}, cli.ExitNotAllowed, "拒绝 策略 block-bad"},
		{"vendor from the configuration", []string{"search", "--config", paloaltoConf,
			"--src", "192.0.2.7", "--dst", "10.0.0.9", "--service", "tcp/443"}, cli.ExitNotAllowed, "拒绝 策略 block-bad"},
		{"inconsistent return translation needs review", []string{"search", "--config", paloaltoConf,
			"--src", "203.0.113.9", "--dst", "172.16.0.11", "--service", "tcp/443", "--nat", "static", "--nat-ip", "198.51.100.11"}, cli.ExitUndecided, "静态 NAT 映射的回程源地址转换与请求不符"},
		{"same interface without zone evidence needs review", []string{"search", "--config", paloaltoConf,
			"--src", "10.0.0.5", "--dst", "10.0.0.9", "--service", "tcp/443"}, cli.ExitUndecided, "结论：需确认"},
		{"usage", []string{"usage", "--vendor", "paloalto", "--config", paloaltoConf, "--addr", "172.16.0.10"}, cli.ExitOK, "web-01"},
		{"design", []string{"search", "-vv", "--vendor", "paloalto", "--config", paloaltoConf,
			"--src", "10.0.7.0/24", "--dst", "172.16.0.40", "--service", "tcp/8443", "--from-zone", "trust", "--to-zone", "dmz", "--name", "req"},
			cli.ExitNotAllowed, "set rulebase security rules req action allow"},
		{"audit", []string{"audit", "--vendor", "hillstone", "--config", hillstoneConf}, cli.ExitOK, "未使用的地址对象"},
		{"unknown vendor", []string{"parse", "--vendor", "acme", "--config", hillstoneConf}, cli.ExitUsage, ""},
		{"vendor conflicts with backup", []string{"parse", "--vendor", "hillstone", "--config", paloaltoConf}, cli.ExitUsage, ""},
		{"deploy rejects files", []string{"deploy", "--vendor", "hillstone", "--config", hillstoneConf,
			"--src", "10.0.0.1", "--dst", "10.0.0.2", "--service", "tcp/22"}, cli.ExitUsage, ""},
		{"missing traffic", []string{"search", "--vendor", "hillstone", "--config", hillstoneConf}, cli.ExitUsage, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			code, out, errOut := run(t, "", tt.args...)
			if code != tt.code || !strings.Contains(out, tt.want) {
				t.Fatalf("code %d (want %d)\nstdout:\n%s\nstderr:\n%s", code, tt.code, out, errOut)
			}
		})
	}
}

func TestRun_QueryJSON(t *testing.T) {
	t.Parallel()
	code, out, errOut := run(t, "", "search", "--json", "--vendor", "paloalto", "--config", paloaltoConf,
		"--src", "10.0.0.5", "--dst", "203.0.113.208", "--service", "udp/53")
	var res struct {
		Firewalls []struct {
			Paths []struct {
				From string `json:"from"`
				To   string `json:"to"`
			} `json:"paths"`
		} `json:"firewalls"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("code %d: %v\n%s%s", code, err, out, errOut)
	}
	if len(res.Firewalls) != 1 || len(res.Firewalls[0].Paths) != 1 || res.Firewalls[0].Paths[0].From != "trust" || res.Firewalls[0].Paths[0].To != "untrust" {
		t.Fatalf("report %+v", res)
	}
}

func TestRun_MixedAddressAndDomain(t *testing.T) {
	t.Parallel()
	const domain = "api.example.com"
	dir := t.TempDir()
	code, out, stderr := run(t, "", "search", "--config", paloaltoConf, "--host", "192.0.2.88", "--timezone", "UTC", "--json",
		"--src", "10.0.7.1", "--dst", "172.16.0.40,"+domain, "--service", "app:ssh", "--plan-out", dir)
	var got struct {
		Status string
		Flows  []struct{ Dst, Status string }
		Gaps   []struct{ Domain, Application string } `json:"unlocated_domains"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("report: %v, exit %d, %s", err, code, stderr)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 0 || code != cli.ExitUndecided || got.Status != "indeterminate" ||
		len(got.Gaps) != 1 || got.Gaps[0].Domain != domain || got.Gaps[0].Application != "ssh" ||
		len(got.Flows) != 2 || got.Flows[0].Dst != "172.16.0.40" || got.Flows[1].Dst != domain || got.Flows[1].Status != "unlocated" {
		t.Fatalf("mixed request: report %+v, exit %d, files %v, err %v", got, code, files, err)
	}
}

func TestRun_CollectThenQuerySnapshot(t *testing.T) {
	t.Parallel()
	store := t.TempDir() + "/snapshots"
	if code, out, diag := run(t, "", "snapshot", "list", "--format", "json", "--snapshot-store", store); code != cli.ExitOK || strings.TrimSpace(out) != "[]" {
		t.Fatalf("empty snapshot list: %d %s%s", code, out, diag)
	}
	code, out, errOut := run(t, "", "snapshot", "import", "--vendor", "paloalto", "--config", paloaltoConf, "--snapshot-store", store, "--name", "pa1")
	if code != cli.ExitOK || !strings.Contains(out, "已保存快照 pa1") {
		t.Fatalf("collect: %d\n%s%s", code, out, errOut)
	}
	before, err := os.ReadFile(filepath.Join(store, "pa1", "meta.json"))
	if err != nil {
		t.Fatal(err)
	}
	code, _, _ = run(t, "", "collect", "--snapshot-name", "pa1", "--name", "pa1", "--snapshot-store", store)
	after, err := os.ReadFile(filepath.Join(store, "pa1", "meta.json"))
	if err != nil || code != cli.ExitUsage || !bytes.Equal(before, after) {
		t.Fatalf("collect from a snapshot: code %d, error %v", code, err)
	}
	code, out, errOut = run(t, "", "snapshot", "list", "--snapshot-store", store)
	if code != cli.ExitOK || !strings.Contains(out, "pa1") {
		t.Fatalf("list: %d\n%s%s", code, out, errOut)
	}
	code, out, errOut = run(t, "", "search", "-vv", "--snapshot-name", "pa1", "--snapshot-store", store,
		"--src", "10.0.0.5", "--dst", "203.0.113.208", "--service", "udp/53")
	if code != cli.ExitNotAllowed || !strings.Contains(out, "路径 trust(ethernet1/2) → untrust") {
		t.Fatalf("query snapshot: %d\n%s%s", code, out, errOut)
	}
	code, out, errOut = run(t, "", "search", "--json", "--snapshot-name", "pa1", "--snapshot-store", store,
		"--src", "10.0.0.5", "--dst", "203.0.113.208", "--service", "udp/53")
	if code != cli.ExitNotAllowed || !strings.Contains(out, `"snapshot": "pa1"`) || !strings.Contains(out, `"imported_at":`) || !strings.Contains(out, `"fingerprint":`) {
		t.Fatalf("snapshot evidence: %d\n%s%s", code, out, errOut)
	}
	code, _, _ = run(t, "", "deploy", "--snapshot-name", "pa1", "--snapshot-store", store, "--src", "10.0.0.1", "--dst", "10.0.0.2", "--service", "tcp/22")
	if code != cli.ExitUsage {
		t.Fatalf("deploy from snapshot: %d", code)
	}
	code, _, _ = run(t, "", "snapshot", "import", "--config", paloaltoConf, "--host", "192.0.2.7", "--snapshot-store", store, "--name", "managed")
	if code != cli.ExitOK {
		t.Fatalf("collect bound snapshot: %d", code)
	}
	for _, tt := range []struct {
		host string
		code int
	}{{"192.0.2.8", cli.ExitUsage}, {"::ffff:192.0.2.7", cli.ExitOK}} {
		code, _, errOut = run(t, "", "parse", "--snapshot-name", "managed", "--snapshot-store", store, "--host", tt.host)
		if code != tt.code {
			t.Fatalf("snapshot with host %s: %d %s", tt.host, code, errOut)
		}
	}
}

func TestRun_Locate(t *testing.T) {
	t.Parallel()
	store := t.TempDir() + "/snapshots"
	for name, args := range map[string][]string{
		"hs1": {"--vendor", "hillstone", "--config", hillstoneConf},
		"pa1": {"--vendor", "paloalto", "--config", paloaltoConf},
	} {
		if code, out, errOut := run(t, "", append([]string{"snapshot", "import", "--snapshot-store", store, "--name", name}, args...)...); code != cli.ExitOK {
			t.Fatalf("collect %s: %d %s%s", name, code, out, errOut)
		}
	}
	code, out, errOut := run(t, "", "search", "-v", "--snapshot-store", store, "--src", "10.0.0.5", "--dst", "172.16.0.40", "--service", "tcp/8443", "--name", "req")
	if code != cli.ExitNotAllowed || !strings.Contains(out, "目标设备 pa1") {
		t.Fatalf("locate: %d\n%s%s", code, out, errOut)
	}
}

func TestRun_ServiceBook(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	book := filepath.Join(dir, "book.json")
	if err := os.WriteFile(book, []byte(`{"HTTPS":["tcp/443","tcp/8443"],"TICKET":["tcp/8443"],"TCP_8080":["udp/8080"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := run(t, "", "predefined-service", "--vendor", "hillstone", "--predefined-service", book)
	if code != cli.ExitOK || !strings.Contains(out, "tcp/443,tcp/8443") || !strings.Contains(out, "SSH") {
		t.Fatalf("services: %d\n%s", code, out)
	}
	args := []string{"search", "--vendor", "hillstone", "--config", hillstoneConf, "--timezone", "UTC",
		"--src", "198.51.100.9", "--dst", "172.16.0.10", "--service", "tcp/8443"}
	if code, _, _ := run(t, "", args...); code != cli.ExitNotAllowed {
		t.Fatalf("default book: %d", code)
	}
	if code, out, _ := run(t, "", append(args, "--predefined-service", book)...); code != cli.ExitOK {
		t.Fatalf("device book: %d\n%s", code, out)
	}

	store := filepath.Join(dir, "snapshots")
	collect := func(name string) {
		t.Helper()
		if code, _, errOut := run(t, "", "snapshot", "import", "--name", name, "--config", hillstoneConf, "--predefined-service", book, "--snapshot-store", store); code != cli.ExitOK {
			t.Fatalf("collect %s: %d %s", name, code, errOut)
		}
	}
	search := []string{"search", "--no-design", "--snapshot-store", store, "--src", "198.51.100.9", "--dst", "172.16.0.10", "--from-zone", "untrust", "--to-zone", "dmz"}
	collect("edge")
	meta := filepath.Join(store, "edge", "meta.json")
	for _, phase := range []string{"collected", "model upgrade"} {
		if phase == "model upgrade" {
			body, err := os.ReadFile(meta)
			if err != nil {
				t.Fatal(err)
			}
			old := regexp.MustCompile(`"model": [0-9]+`).ReplaceAll(body, []byte(`"model": 1`))
			if bytes.Equal(old, body) {
				t.Fatal("stored model was not changed for the upgrade")
			}
			if err := os.WriteFile(meta, old, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for _, source := range [][]string{{"--snapshot-name", "edge"}, {}} {
			args := slices.Concat(search, source, []string{"--service", "ticket", "--json"})
			code, out, stderr := run(t, "", args...)
			if code != cli.ExitOK || !strings.Contains(out, `"status": "full-match"`) || !strings.Contains(out, `"result": "tcp/8443"`) {
				t.Fatalf("%s %v: %d\n%s%s", phase, source, code, out, stderr)
			}
			if phase == "model upgrade" && len(source) != 0 && !strings.Contains(stderr, "重新解析") {
				t.Fatal("stale snapshot was not reparsed")
			}
		}
	}
	code, out, stderr := run(t, "", "predefined-service", "--snapshot-name", "edge", "--snapshot-store", store, "--predefined-service", book, "--json")
	var dump map[string][]string
	if err := json.Unmarshal([]byte(out), &dump); code != cli.ExitOK || err != nil || !slices.Equal(dump["TCP_8080"], []string{"udp/8080"}) {
		t.Fatalf("recorded book with a locally shadowed service: %d, %v, %s", code, err, stderr)
	}
	if err := os.WriteFile(book, []byte(`{"TICKET":["tcp/443"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = run(t, "", slices.Concat(search, []string{"--snapshot-name", "edge", "--service", "ticket", "--predefined-service", book})...)
	if code != cli.ExitUsage || !strings.Contains(stderr, "重新采集") {
		t.Fatalf("mismatched book: %d %s", code, stderr)
	}
	collect("peer")
	for _, args := range [][]string{
		slices.Concat(search, []string{"--service", "ticket,tcp/443", "--format", "json"}),
		{"block", "--dst", "172.16.0.10", "--service", "ticket", "--snapshot-store", store, "--json"},
	} {
		code, out, stderr = run(t, "", args...)
		if code != cli.ExitUsage || out != "" || !strings.Contains(stderr, "ticket") || !strings.Contains(stderr, "不同定义") {
			t.Fatalf("conflicting recorded books: %d stdout %q stderr %s", code, out, stderr)
		}
	}
	code, out, stderr = run(t, "", slices.Concat(search, []string{"--service", "tcp/443", "--json"})...)
	if code != cli.ExitOK || !strings.Contains(out, `"status": "full-match"`) {
		t.Fatalf("explicit port with conflicting books: %d %s%s", code, out, stderr)
	}
	csv := filepath.Join(dir, "tickets.csv")
	if err := os.WriteFile(csv, []byte("bad,198.51.100.9,172.16.0.10,ticket\ngood,198.51.100.9,172.16.0.10,tcp/443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, stderr = run(t, "", "search", "--snapshot-store", store, "--file", csv, "--format", "json", "--no-design")
	var tickets []struct {
		Report *struct{ Status string }
		Error  string
	}
	if err := json.Unmarshal([]byte(out), &tickets); err != nil || code != cli.ExitUsage || len(tickets) != 2 || tickets[0].Error == "" ||
		tickets[1].Report == nil || tickets[1].Report.Status != "full-match" || !strings.Contains(stderr, "工单 bad") {
		t.Fatalf("batch with one conflicting name: %d %s%s", code, out, stderr)
	}
}

func TestRun_Check(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := dir + "/snapshots"
	if code, out, errOut := run(t, "", "snapshot", "import", "--snapshot-store", store, "--name", "pa1", "--vendor", "paloalto", "--config", paloaltoConf); code != cli.ExitOK {
		t.Fatalf("collect: %d %s%s", code, out, errOut)
	}
	inv := dir + "/firemon.yaml"
	yaml := "firewalls:\n  - name: pa1\n    protected:\n      - zone: trust\n        networks: [10.0.0.0/16]\n"
	if err := os.WriteFile(inv, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	artifacts := t.TempDir()
	code, out, errOut := run(t, "", "search", "-vv", "--snapshot-store", store, "--inventory", inv, "--plan-out", artifacts,
		"--src", "10.0.5.0 255.255.255.0，172.31.0.9", "--dst", "203.0.113.208", "--service", "53/udp", "--name", "REQ-7")
	if code != cli.ExitUndecided || !strings.HasPrefix(out, "结论：需确认") {
		t.Fatalf("one source is outside inventory coverage: code %d\n%s%s", code, out, errOut)
	}
	if files, err := os.ReadDir(artifacts); err != nil || len(files) != 0 {
		t.Fatalf("incomplete request exported %v: %v", files, err)
	}
	for _, want := range []string{"结论：", "■ pa1：", "受保护网段未覆盖：源 172.31.0.9", "地址+掩码已转换为网段", "目标设备 pa1"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q (code %d)\n%s%s", want, code, out, errOut)
		}
	}
	code, out, _ = run(t, "", "search", "--json", "--snapshot-store", store, "--inventory", inv, "--src", "10.0.5.1", "--dst", "203.0.113.208", "--service", "udp 53")
	var rep struct {
		Status    string `json:"status"`
		Firewalls []struct {
			Status string `json:"status"`
		} `json:"firewalls"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil || len(rep.Firewalls) != 1 || rep.Status == "" {
		t.Fatalf("json report (code %d): %v\n%s", code, err, out)
	}
}

// fleet stores the PAN-OS fixture as pa1 and writes an inventory
// protecting 10.0.0.0/16 behind trust; extra is appended to the inventory.
func fleet(t *testing.T, extra string) (store, inv string) {
	t.Helper()
	dir := t.TempDir()
	store = dir + "/snapshots"
	if code, out, errOut := run(t, "", "snapshot", "import", "--snapshot-store", store, "--name", "pa1", "--vendor", "paloalto", "--config", paloaltoConf); code != cli.ExitOK {
		t.Fatalf("collect: %d %s%s", code, out, errOut)
	}
	inv = dir + "/firemon.yaml"
	yaml := extra + "firewalls:\n  - name: pa1\n    protected:\n      - zone: trust\n        networks: [10.0.0.0/16]\n"
	if err := os.WriteFile(inv, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return store, inv
}

// The everyday question needs only --src, --dst and --service: the store
// and inventory come from the environment, or the inventory names the store.
func TestRun_CheckDefaults(t *testing.T) {
	t.Parallel()
	store, inv := fleet(t, "")
	env := map[string]string{"FIREMON_STORE": store, "FIREMON_INVENTORY": inv}
	code, out, errOut := runEnv(t, env, "", "search", "-v", "--src", "10.0.5.1", "--dst", "203.0.113.208", "--service", "udp 53")
	if code != cli.ExitNotAllowed || !strings.Contains(out, "目标设备 pa1") {
		t.Fatalf("code %d\n%s%s", code, out, errOut)
	}
	_, invWithStore := fleet(t, "store: snapshots\n")
	code, out, errOut = runEnv(t, map[string]string{"FIREMON_INVENTORY": invWithStore}, "", "search", "--src", "10.0.5.1", "--dst", "203.0.113.208", "--service", "udp 53", "--no-design")
	// udp/53 is identified as DNS (ADR 0017): the ssl/web-browsing rule
	// does not match it, so the result is a definite need, not undecided.
	if code != cli.ExitNotAllowed || strings.Contains(out, "命令") || !strings.Contains(out, "默认拒绝") {
		t.Fatalf("inventory store, no design: code %d\n%s%s", code, out, errOut)
	}
	code, out, _ = runEnv(t, env, "", "search", "--json", "--src", "10.0.5.1", "--dst", "203.0.113.208", "--service", "udp 53")
	var rep struct {
		Firewalls []struct {
			Scripts []struct {
				Commands []string `json:"commands"`
				Rollback []string `json:"rollback"`
			} `json:"scripts"`
		} `json:"firewalls"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil || len(rep.Firewalls) != 1 || len(rep.Firewalls[0].Scripts) == 0 || len(rep.Firewalls[0].Scripts[0].Rollback) == 0 {
		t.Fatalf("json carries the commands (code %d): %v\n%s", code, err, out)
	}
}

func TestRun_UsageErrors(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"chek"},
		{"10.0.0.1", "10.0.0.2", "tcp/22"},
		{"search", "10.0.0.1", "10.0.0.2", "tcp/22"},
		{"check", "--src", "10.0.0.1", "--dst", "10.0.0.2", "--service", "tcp/22"},
		{"query", "--src", "10.0.0.1", "--dst", "10.0.0.2", "--service", "tcp/22"},
		{"search", "--src", "10.0.0.1", "--dst", "10.0.0.2"},
	} {
		code, _, errOut := run(t, "", args...)
		if code != cli.ExitUsage || strings.Count(errOut, "firemon:") > 1 {
			t.Errorf("%v: code %d, stderr %q", args, code, errOut)
		}
	}
}

// A request a specific deny blocks needs a new rule: the design places it
// before the deny and asks to confirm bypassing it.
func TestRun_CheckBlockedDesignsBeforeTheDeny(t *testing.T) {
	t.Parallel()
	args := []string{"search", "-v", "--vendor", "paloalto", "--config", paloaltoConf, "--src", "192.0.2.7", "--dst", "10.0.0.9", "--service", "tcp/443", "--name", "REQ-9"}
	code, out, errOut := run(t, "", args...)
	for _, want := range []string{"结论：需要变更", "被策略 block-bad 拒绝", "拒绝策略：策略 block-bad（第 1 条）", "新策略排在拒绝策略 block-bad 之前"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q (code %d)\n%s%s", want, code, out, errOut)
		}
	}
	if code != cli.ExitNotAllowed {
		t.Fatalf("a verified change is ready: code %d", code)
	}
	// Paths and candidates are detail.
	if strings.Contains(out, "路径 ") {
		t.Fatalf("default output shows paths:\n%s", out)
	}
	_, verbose, _ := run(t, "", append(args, "-v")...)
	if !strings.Contains(verbose, "路径 untrust") || !strings.Contains(verbose, "move rulebase security rules REQ-9 before block-bad") {
		t.Fatalf("-v shows the paths:\n%s", verbose)
	}
}

// A fully matched request shows the rule that permits it and nothing to do.
func TestRun_CheckFullMatch(t *testing.T) {
	t.Parallel()
	code, out, errOut := run(t, "", "search", "-v", "--vendor", "hillstone", "--config", hillstoneConf, "--timezone", "UTC",
		"--src", "198.51.100.9", "--dst", "172.16.0.10", "--service", "tcp/443")
	want := "结论：无需变更。当前配置已放通申请流量\n\n■ lab-fw1：完全命中\n  配置依据：配置文件 " + hillstoneConf + "，指纹 <hash>\n" +
		`  ✓ 已放通  198.51.100.9 -> 172.16.0.10 tcp/443
      放通策略：策略 1 web-in（第 2 条）
    命中放通策略
       ID：1  名称：web-in  顺序：第 2 条  动作：放通（已启用）
       区域：untrust → dmz
       源地址：Any（0.0.0.0/0、::/0）  →  目的地址：web-servers（172.16.0.10、172.16.0.20-172.16.0.29）
       服务：web（HTTP（tcp/80）、HTTPS（tcp/443）、TCP_8080（tcp/8080））  应用：任意
       时间：永久  日志：会话结束
  现有策略配置 策略 1 web-in @ lab-fw1
rule id 1
  action permit
  log session-end
  src-zone "untrust"
  dst-zone "dmz"
  src-addr "Any"
  dst-addr "web-servers"
  service "web"
  name "web-in"
exit
  处置：无需变更
`
	if code != cli.ExitOK || regexp.MustCompile(`指纹 [0-9a-f]{16}\n`).ReplaceAllString(out, "指纹 <hash>\n") != want {
		t.Fatalf("code %d\n%s%s", code, out, errOut)
	}
}

// nat looks an address up both ways and says which entries take effect.
func TestRun_NAT(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		conf, ip string
		want     []string
	}{
		{paloaltoConf, "172.16.0.10", []string{"被发布：公网 198.51.100.80 tcp/80,tcp/8080 ⇒ 内部 172.16.0.10 tcp/8080  [NAT 规则 dnat-web（第 1 条），区域 untrust → untrust，已启用，未发现完整遮蔽]"}},
		{paloaltoConf, "198.51.100.80", []string{"入站目的转换：公网 198.51.100.80 tcp/80,tcp/8080 ⇒ 内部 172.16.0.10 tcp/8080"}},
		{paloaltoConf, "172.16.0.11", []string{"[NAT 规则 static-web（第 3 条），区域 dmz → untrust，被前面的规则 snat-out 完全覆盖]", "被发布：公网 198.51.100.11 ⇒ 内部 172.16.0.11  [静态 NAT static-web，内部源区域 任意，映射可见区域 untrust，已启用，未发现完整遮蔽]"}},
		{hillstoneConf, "10.1.0.5", []string{"[NAT 规则 2（第 2 条），区域 任意 → 任意，已禁用]"}},
		{hillstoneConf, "172.16.0.10", []string{"被发布：公网 198.51.100.80 tcp/80 ⇒ 内部 172.16.0.10 tcp/8080  [NAT 规则 1（第 1 条），区域 任意 → 任意，已启用，未发现完整遮蔽]"}},
	} {
		code, out, errOut := run(t, "", "nat", "--config", tt.conf, "--ip", tt.ip)
		for _, w := range tt.want {
			if code != cli.ExitOK || !strings.Contains(out, w) {
				t.Errorf("%s %s: missing %q (code %d)\n%s%s", tt.conf, tt.ip, w, code, out, errOut)
			}
		}
	}
	// The public address of a source translation is not "translated when
	// it goes out" by a rule for traffic from the inside.
	_, out, _ := run(t, "", "nat", "--config", paloaltoConf, "--ip", "198.51.100.80")
	if strings.Contains(out, "出访源转换") {
		t.Errorf("an inside source rule listed for a public address:\n%s", out)
	}
}

// block denies traffic on every firewall with a verified rule placed
// before the first rule that may match it.
func TestRun_Block(t *testing.T) {
	t.Parallel()
	args := []string{"block", "--config", paloaltoConf, "--host", "192.0.2.88", "--dst", "172.16.0.10", "--service", "443"}
	for _, flags := range [][]string{nil, {"-v"}, {"-vv"}} {
		code, out, diag := run(t, "", slices.Concat(args, flags)...)
		if code != cli.ExitNotAllowed {
			t.Fatalf("block %v: code %d, %s", flags, code, diag)
		}
		for _, want := range []string{"目标设备 lab-pa1(192.0.2.88)", "新增策略 B-20261117-001（置于策略", "变更命令：", "move rulebase security rules B-20261117-001 before", "回退命令：", "delete rulebase security rules B-20261117-001"} {
			if !strings.Contains(out, want) {
				t.Errorf("block %v missing %q: %s", flags, want, out)
			}
		}
	}
	if code, _, _ := run(t, "", "block", "--config", paloaltoConf); code != cli.ExitUsage {
		t.Errorf("block without an address: code %d", code)
	}
}

func TestBlockReviewDoesNotHideIndependentPlans(t *testing.T) {
	t.Parallel()
	backups, plans := t.TempDir(), t.TempDir()
	for name, vsys := range map[string]string{"LAB-FW01-192.0.2.1.txt": "vsys1", "LAB-FW02-192.0.2.2.txt": "vsys2"} {
		config := "set network virtual-router default\nset vsys " + vsys + " zone trust network layer3 ethernet1/2\nset vsys " + vsys + " rulebase security rules web action allow\n"
		if err := os.WriteFile(filepath.Join(backups, name), []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"block", "--backup-dir", backups, "--dst", "198.51.100.22", "--service", "tcp/443"}
	code, out, diag := run(t, "", args...)
	if code != cli.ExitUndecided || !strings.Contains(out, "待执行 1，需复核 1") {
		t.Fatalf("mixed result: %d %s %s", code, out, diag)
	}
	code, out, diag = run(t, "", append(args, "--plan-out", plans, "--format", "json")...)
	var rows []struct {
		Disposition string
		Artifact    string
		Reason      string `json:"review_reason"`
	}
	if code != cli.ExitUndecided || json.Unmarshal([]byte(out), &rows) != nil || len(rows) != 2 ||
		rows[0].Disposition != "planned" || rows[0].Artifact == "" || rows[1].Disposition != "review" || rows[1].Artifact != "" || rows[1].Reason == "" {
		t.Fatalf("incomplete results: %d %s %s", code, out, diag)
	}
}

func TestApplicationChangeReview(t *testing.T) {
	t.Parallel()
	for _, command := range []string{"search", "block"} {
		code, out, errOut := run(t, "", command, "-vv", "--config", paloaltoConf, "--src", "10.0.7.1", "--dst", "172.16.0.40", "--service", "app:ping")
		if code != cli.ExitNotAllowed || !strings.Contains(strings.ToLower(out), "ping") || !strings.Contains(out, "service application-default") ||
			strings.Contains(out, "放通全部服务") || strings.Contains(out, "任意服务") || strings.Contains(out, "，服务 任意") {
			t.Errorf("%s scope: code %d\n%s%s", command, code, out, errOut)
		}
	}
}

// TestSearchBackupDirectory reads the fleet from a configuration backup
// directory: firewall files become members, HA copies pair by name, other
// vendors' files are skipped.
func TestHelpWithInvalidSettings(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "firemon.yml")
	if err := os.WriteFile(path, []byte("invalid: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"FIREMON_CONFIG": path}
	for _, args := range [][]string{{"help", "search"}, {"help", "snapshot", "import"}, {"completion", "zsh"}, {"search", "--help"}} {
		code, out, diag := runEnv(t, env, "", args...)
		if code != cli.ExitOK || out == "" || diag != "" {
			t.Errorf("%v: exit %d, stderr %q", args, code, diag)
		}
	}
	for _, topic := range [][]string{{"absent"}, {"search", "absent"}, {"zones", "absent"}} {
		code, out, diag := runEnv(t, env, "", append([]string{"help"}, topic...)...)
		if code != cli.ExitUsage || out != "" || !strings.Contains(diag, "未知的帮助主题") || !strings.Contains(diag, "firemon --help") {
			t.Errorf("help %v: exit %d, stdout %q, stderr %q", topic, code, out, diag)
		}
	}
	if code, _, diag := runEnv(t, env, "", "snapshot", "list"); code != cli.ExitUsage || diag == "" {
		t.Errorf("collect: exit %d, stderr %q", code, diag)
	}
}

func TestSearchBackupDirectory(t *testing.T) {
	t.Parallel()
	conf, err := os.ReadFile(hillstoneConf)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ha := append(append([]byte{}, conf...), []byte("\nha cluster 1\n")...)
	for name, body := range map[string][]byte{
		"LAB-FW01-192.0.2.1.txt": ha, "LAB-FW02-2001:db8::2.txt": ha,
		"LAB-SW01-192.0.2.3.txt": []byte("set system host-name switch\n"), "notes.txt": []byte("x"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, out, errOut := run(t, "", "search", "--backup-dir", dir, "--timezone", "UTC",
		"--src", "198.51.100.9", "--dst", "172.16.0.10", "--service", "tcp/443")
	if code != cli.ExitOK || !strings.Contains(out, "结论：无需变更。当前配置已放通申请流量") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	if !strings.Contains(errOut, "载入 2 台防火墙（1 个集群）") {
		t.Errorf("summary missing: %s", errOut)
	}
	for _, cmd := range []string{"health", "converge"} {
		code, out, diag := run(t, "", cmd, "--backup-dir", dir, "--cluster", "LAB,absent", "--json")
		if code != cli.ExitUsage || out != "" || !strings.Contains(diag, "absent") {
			t.Fatalf("%s accepted a partial cluster selection: %d %s %s", cmd, code, out, diag)
		}
	}
	out2 := t.TempDir()
	code, out, errOut = run(t, "", "converge", "plan", "--backup-dir", dir, "--timezone", "UTC", "--out", out2)
	if code != cli.ExitOK || !strings.Contains(out, "已验证全部判定不变") || !strings.Contains(out, "其他登记成员") {
		t.Fatalf("converge with a backup directory: %d\n%s%s", code, out, errOut)
	}
	files, _ := filepath.Glob(filepath.Join(out2, "*-cleanup.txt"))
	if len(files) != 1 || !strings.Contains(files[0], "LAB-FW01-192.0.2.1-cleanup.txt") {
		t.Fatalf("cleanup files %v", files)
	}
	settings := filepath.Join(t.TempDir(), "fleet settings.yml")
	if err := os.WriteFile(settings, []byte("timezone: Asia/Shanghai\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = run(t, "", "health", "--settings", settings, "--backup-dir", dir, "--timezone", "UTC")
	if !strings.Contains(out, "firemon converge --settings '"+settings+"' --timezone 'UTC'") {
		t.Errorf("follow-up command lost report settings: %s", out)
	}
	if code != cli.ExitOK || !strings.Contains(out, "物理成员 2 台，评估对象 1 个，策略 5 条") || !strings.Contains(out, "健康分") {
		t.Fatalf("health: %d\n%s%s", code, out, errOut)
	}
	code, out, errOut = run(t, "", "usage", "--backup-dir", dir, "--addr", "172.16.0.10")
	if code != cli.ExitOK || !strings.Contains(out, "结论：172.16.0.10 涉及 1 个防火墙或 HA 集群") || !strings.Contains(out, "LAB-FW01") {
		t.Fatalf("fleet usage: %d\n%s%s", code, out, errOut)
	}
	code, out, errOut = run(t, "", "zones", "suggest", "--backup-dir", dir)
	if code != cli.ExitOK || !strings.Contains(out, "没有需要补充区域绑定的透明防火墙") {
		t.Fatalf("zones suggest: %d\n%s%s", code, out, errOut)
	}
}

func TestReviewedPlanCLI(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		args []string
		code int
	}{
		{"allow", []string{"search", "--src", "10.0.7.1", "--dst", "172.16.0.40", "--service", "app:ssh"}, cli.ExitNotAllowed},
		{"block", []string{"block", "--dst", "172.16.0.40", "--service", "app:ssh"}, cli.ExitNotAllowed},
		{"cleanup", []string{"converge", "plan"}, cli.ExitOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			args := slices.Concat(tc.args, []string{"--config", paloaltoConf, "--host", "192.0.2.88", "--timezone", "UTC", "--plan-out", dir, "--json"})
			code, _, e := run(t, "", args...)
			files, err := filepath.Glob(filepath.Join(dir, "*.json"))
			if code != tc.code || err != nil || len(files) != 1 {
				t.Fatalf("export (%d, %d files): %s %v", code, len(files), e, err)
			}
			code, s, e := run(t, "", "deploy", "--plan-file", files[0], "--json")
			if code != cli.ExitOK || !strings.Contains(s, "192.0.2.88") || !strings.Contains(s, `"rollback"`) || !strings.Contains(s, `"commit"`) {
				t.Fatalf("offline preview (%d): %s %s", code, s, e)
			}
			preview := []string{"deploy", "--plan-file", files[0]}
			for _, tc := range []struct {
				flags        []string
				want, absent string
			}{
				{nil, "离线预览", "配置基线"},
				{[]string{"-v"}, "配置基线", ""},
				{[]string{"-vv"}, "\ncommit\n", ""},
			} {
				code, out, diag := run(t, "", slices.Concat(preview, tc.flags)...)
				if code != cli.ExitOK || !strings.Contains(out, "192.0.2.88") || !strings.Contains(out, tc.want) || !strings.Contains(out, "下发命令") || !strings.Contains(out, "回退命令") || strings.Count(out, "\ncommit\n") != 2 || tc.absent != "" && strings.Contains(out, tc.absent) {
					t.Errorf("preview %v: exit %d\n%s%s", tc.flags, code, out, diag)
				}
			}
			for _, extra := range [][]string{{"--host", "192.0.2.89"}, {"--src", "any"}, {"--vendor", "hillstone"}} {
				args := append([]string{"deploy", "--apply", "--yes", "--plan-file", files[0]}, extra...)
				if c, _, _ := run(t, "", args...); c != cli.ExitUsage {
					t.Fatalf("accepted conflicting flags %v: exit %d", extra, c)
				}
			}
		})
	}
}

func TestBatchExportsOriginalBaseline(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	tickets := filepath.Join(dir, "tickets.csv")
	rows := "A,10.0.7.1,172.16.0.40,tcp/8443,trust,dmz\nB,10.0.7.2,172.16.0.40,tcp/8443,trust,dmz\n"
	if err := os.WriteFile(tickets, []byte(rows), 0600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := run(t, "", "search", "--file", tickets, "--config", paloaltoConf, "--host", "192.0.2.88", "--timezone", "UTC", "--plan-out", dir)
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if code != cli.ExitNotAllowed || err != nil || len(files) != 1 {
		t.Fatalf("batch (%d, %d files): %s %v", code, len(files), stderr, err)
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Change struct {
			Steps []struct{ Intent struct{ Name string } }
		}
	}
	if err := json.Unmarshal(b, &d); err != nil || len(d.Change.Steps) != 2 || d.Change.Steps[0].Intent.Name != "A" || d.Change.Steps[1].Intent.Name != "B" {
		t.Fatalf("ticket replay order: %+v %v", d, err)
	}
}

func TestOperatorCommandHelp(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		path, want, unwanted string
	}{
		{"search", "--file 工单.csv", "--design "},
		{"collect", "--ssh-user 登录账号", "--config "},
		{"snapshot import", "--config 文件", "--ssh-user "},
		{"snapshot list", "--snapshot-store 目录", "--host "},
		{"hits import", "--file 计数文件", "--timezone "},
		{"hits show", "--name 快照名", "--file "},
		{"health", "--format 格式", "--ssh-user "},
		{"converge", "--min-window 时长", "--plan-out "},
		{"converge plan", "--plan-out 目录", "--apply "},
		{"deploy", "--refresh-snapshot 快照名", "--snapshot-name "},
		{"settings show", "--format 格式", "--vendor "},
	} {
		t.Run(tt.path, func(t *testing.T) {
			t.Parallel()
			path := strings.Fields(tt.path)
			args := append(slices.Clone(path), "--help")
			code, out, diag := runEnv(t, map[string]string{"FIREMON_CONFIG": "/missing/settings.yml"}, "", args...)
			if code != cli.ExitOK || diag != "" || !strings.Contains(out, tt.want) || strings.Contains(out, tt.unwanted) {
				t.Fatalf("help for %s: %d\n%s%s", tt.path, code, out, diag)
			}
			code, topic, diag := run(t, "", append([]string{"help"}, path...)...)
			if code != cli.ExitOK || diag != "" || topic != out {
				t.Fatalf("help topic differs from --help for %s: %d\n%s%s", tt.path, code, topic, diag)
			}
		})
	}
}

func TestOperatorFlagRouting(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"snapshot", "settings", "hits", "zones"} {
		code, out, diag := run(t, "", path, "unknown-operation")
		if code != cli.ExitUsage || out != "" || !strings.Contains(diag, path+" --help") {
			t.Errorf("%s accepted unknown operation: %d %s%s", path, code, out, diag)
		}
	}
	for _, args := range [][]string{
		{"--no-settings", "--format", "json", "settings", "show"},
		{"--config", paloaltoConf, "parse", "--format", "json"},
	} {
		code, out, diag := run(t, "", args...)
		if code != cli.ExitOK || !json.Valid([]byte(out)) {
			t.Errorf("shared options before the operation %v: %d %s%s", args, code, out, diag)
		}
	}
	for _, args := range [][]string{
		{"--config", "unknown.conf", "snapshot", "list"},
		{"zones", "suggest", "--inventory", t.TempDir()},
		{"parse", "--format", "markdown"},
		{"parse", "--config", "unknown.conf", "--snapshot-name", "edge"},
		{"parse", "--dump", "--format", "text"},
		{"health", "--format", "markdown", "--json"},
	} {
		code, out, diag := run(t, "", args...)
		if code != cli.ExitUsage || out != "" || strings.Contains(diag, "找不到文件") {
			t.Errorf("expected rejection before reading input %v: %d %s%s", args, code, out, diag)
		}
	}
}
