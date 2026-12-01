package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/store/archive"
	"github.com/gatework/netops/store/snapshot"

	"github.com/gatework/firemon/hits"
	"github.com/gatework/firemon/internal/cli"
	"github.com/gatework/firemon/vendors/paloalto"
)

const (
	hillstoneConf = "../../vendors/hillstone/testdata/basic.conf"
	paloaltoConf  = "../../vendors/paloalto/testdata/basic.conf"
)

func resultJSON(t *testing.T, command, output string) json.RawMessage {
	t.Helper()
	var doc struct {
		Schema    string
		Generated string
		Result    json.RawMessage
	}
	if err := json.Unmarshal([]byte(output), &doc); err != nil || doc.Schema != "firemon."+command+".v1" || doc.Generated == "" || doc.Result == nil {
		t.Fatalf("unexpected %s document: %v: %s", command, err, output)
	}
	return doc.Result
}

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
		Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errw,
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

func TestHelpOutputFailure(t *testing.T) {
	t.Parallel()
	reader, output := io.Pipe()
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	var diagnostic bytes.Buffer
	code := cli.Run(t.Context(), []string{"--help"}, cli.Deps{Stdout: output, Stderr: &diagnostic})
	if code != 1 || !strings.Contains(diagnostic.String(), "标准输出") {
		t.Fatalf("exit %d, diagnostic %s", code, &diagnostic)
	}
}

func TestHealthCancellationOmitsSuccessReport(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var out, diagnostic bytes.Buffer
	code := cli.Run(ctx, []string{"health", "--config", hillstoneConf, "--no-settings", "--json"}, cli.Deps{
		Stdout: &out, Stderr: &diagnostic, Getenv: func(string) string { return "" },
		Now: func() time.Time {
			cancel()
			return time.Now()
		},
	})
	if code != 130 || out.Len() != 0 {
		t.Fatalf("exit %d, report %s, diagnostic %s", code, &out, &diagnostic)
	}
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
			"--src", "198.51.100.9", "--dst", "172.16.0.10", "--service", "tcp/443"}, cli.ExitOK, "结论：无需变更 —— 已有策略放通"},
		{"query denied", []string{"search", "--vendor", "paloalto", "--config", paloaltoConf,
			"--src", "192.0.2.7", "--dst", "10.0.0.9", "--service", "tcp/443"}, cli.ExitNotAllowed, "原被策略 block-bad 拒绝"},
		{"vendor from the configuration", []string{"search", "--config", paloaltoConf,
			"--src", "192.0.2.7", "--dst", "10.0.0.9", "--service", "tcp/443"}, cli.ExitNotAllowed, "原被策略 block-bad 拒绝"},
		{"inconsistent return translation needs review", []string{"search", "--config", paloaltoConf,
			"--src", "203.0.113.9", "--dst", "172.16.0.11", "--service", "tcp/443", "--nat", "static", "--nat-ip", "198.51.100.11"}, cli.ExitUndecided, "静态 NAT 映射的回程源地址转换与请求不符"},
		{"same interface without zone evidence needs review", []string{"search", "--config", paloaltoConf,
			"--src", "10.0.0.5", "--dst", "10.0.0.9", "--service", "tcp/443"}, cli.ExitUndecided, "结论：需确认"},
		{"usage", []string{"usage", "--vendor", "paloalto", "--config", paloaltoConf, "--addr", "172.16.0.10"}, cli.ExitOK, "web-01"},
		{"design", []string{"search", "--vendor", "paloalto", "--config", paloaltoConf,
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
	if err := json.Unmarshal(resultJSON(t, "search", out), &res); err != nil {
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
	if err := json.Unmarshal(resultJSON(t, "search", out), &got); err != nil {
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
	code, out, errOut := run(t, "", "collect", "--vendor", "paloalto", "--config", paloaltoConf, "--store", store, "--name", "pa1")
	if code != cli.ExitOK || !strings.Contains(out, "已保存快照 pa1") {
		t.Fatalf("collect: %d\n%s%s", code, out, errOut)
	}
	before, err := os.ReadFile(filepath.Join(store, "pa1", "meta.json"))
	if err != nil {
		t.Fatal(err)
	}
	code, _, _ = run(t, "", "collect", "--snapshot-name", "pa1", "--name", "pa1", "--store", store)
	after, err := os.ReadFile(filepath.Join(store, "pa1", "meta.json"))
	if err != nil || code != cli.ExitUsage || !bytes.Equal(before, after) {
		t.Fatalf("collect from a snapshot: code %d, error %v", code, err)
	}
	code, out, errOut = run(t, "", "collect", "--list", "--store", store)
	if code != cli.ExitOK || !strings.Contains(out, "pa1") {
		t.Fatalf("list: %d\n%s%s", code, out, errOut)
	}
	code, out, errOut = run(t, "", "search", "-vv", "--snapshot-name", "pa1", "--snapshot-store", store,
		"--src", "10.0.0.5", "--dst", "203.0.113.208", "--service", "udp/53")
	if code != cli.ExitNotAllowed || !strings.Contains(out, "路径 trust(ethernet1/2) → untrust") {
		t.Fatalf("query snapshot: %d\n%s%s", code, out, errOut)
	}
	code, out, errOut = run(t, "", "search", "--json", "--snapshot-name", "pa1", "--store", store,
		"--src", "10.0.0.5", "--dst", "203.0.113.208", "--service", "udp/53")
	if code != cli.ExitNotAllowed || !strings.Contains(out, `"snapshot": "pa1"`) || !strings.Contains(out, `"imported_at":`) || !strings.Contains(out, `"fingerprint":`) {
		t.Fatalf("snapshot evidence: %d\n%s%s", code, out, errOut)
	}
	code, _, _ = run(t, "", "deploy", "--snapshot", "pa1", "--store", store, "--src", "10.0.0.1", "--dst", "10.0.0.2", "--service", "tcp/22")
	if code != cli.ExitUsage {
		t.Fatalf("deploy from snapshot: %d", code)
	}
	code, _, _ = run(t, "", "collect", "--config", paloaltoConf, "--host", "192.0.2.7", "--store", store, "--name", "managed")
	if code != cli.ExitOK {
		t.Fatalf("collect bound snapshot: %d", code)
	}
	for _, tt := range []struct {
		host string
		code int
	}{{"192.0.2.8", cli.ExitUsage}, {"::ffff:192.0.2.7", cli.ExitOK}} {
		code, _, errOut = run(t, "", "parse", "--snapshot-name", "managed", "--store", store, "--host", tt.host)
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
		if code, out, errOut := run(t, "", append([]string{"collect", "--store", store, "--name", name}, args...)...); code != cli.ExitOK {
			t.Fatalf("collect %s: %d %s%s", name, code, out, errOut)
		}
	}
	code, out, errOut := run(t, "", "search", "-v", "--store", store, "--design", "--src", "10.0.0.5", "--dst", "172.16.0.40", "--service", "tcp/8443", "--name", "req")
	if code != cli.ExitNotAllowed || !strings.Contains(out, "在 pa1 上执行") {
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
		if code, _, errOut := run(t, "", "collect", "--name", name, "--config", hillstoneConf, "--predefined-service", book, "--store", store); code != cli.ExitOK {
			t.Fatalf("collect %s: %d %s", name, code, errOut)
		}
	}
	search := []string{"search", "--no-design", "--store", store, "--src", "198.51.100.9", "--dst", "172.16.0.10", "--from-zone", "untrust", "--to-zone", "dmz"}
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
	code, out, stderr := run(t, "", "predefined-service", "--snapshot-name", "edge", "--store", store, "--predefined-service", book, "--json")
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
		{"block", "--dst", "172.16.0.10", "--service", "ticket", "--store", store, "--json"},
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
	code, out, stderr = run(t, "", slices.Concat(search, []string{"--file", csv, "--format", "json"})...)
	var tickets []struct {
		Report *struct{ Status string }
		Error  string
	}
	if err := json.Unmarshal(resultJSON(t, "search", out), &tickets); err != nil || code != cli.ExitUndecided || len(tickets) != 2 || tickets[0].Error == "" ||
		tickets[1].Report == nil || tickets[1].Report.Status != "full-match" || !strings.Contains(stderr, "工单 bad") {
		t.Fatalf("batch with one conflicting name: %d %s%s", code, out, stderr)
	}
}

func TestRun_Check(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := dir + "/snapshots"
	if code, out, errOut := run(t, "", "collect", "--store", store, "--name", "pa1", "--vendor", "paloalto", "--config", paloaltoConf); code != cli.ExitOK {
		t.Fatalf("collect: %d %s%s", code, out, errOut)
	}
	inv := dir + "/firemon.yaml"
	yaml := "firewalls:\n  - name: pa1\n    protected:\n      - zone: trust\n        networks: [10.0.0.0/16]\n"
	if err := os.WriteFile(inv, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	artifacts := t.TempDir()
	code, out, errOut := run(t, "", "search", "-v", "--store", store, "--inventory", inv, "--plan-out", artifacts,
		"--src", "10.0.5.0 255.255.255.0，172.31.0.9", "--dst", "203.0.113.208", "--service", "53/udp", "--name", "REQ-7")
	if code != cli.ExitUndecided || !strings.HasPrefix(out, "结论：需确认") {
		t.Fatalf("one source is outside inventory coverage: code %d\n%s%s", code, out, errOut)
	}
	if files, err := os.ReadDir(artifacts); err != nil || len(files) != 0 {
		t.Fatalf("incomplete request exported %v: %v", files, err)
	}
	for _, want := range []string{"结论：", "■ pa1：", "不在任何防火墙的受保护网段内（库存未覆盖，或确实不经过防火墙）：源 172.31.0.9", "地址+掩码已转换为网段", "在 pa1 上执行"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q (code %d)\n%s%s", want, code, out, errOut)
		}
	}
	code, out, _ = run(t, "", "search", "--json", "--store", store, "--inventory", inv, "--src", "10.0.5.1", "--dst", "203.0.113.208", "--service", "udp 53")
	var rep struct {
		Status    string `json:"status"`
		Firewalls []struct {
			Status string `json:"status"`
		} `json:"firewalls"`
	}
	if err := json.Unmarshal(resultJSON(t, "search", out), &rep); err != nil || len(rep.Firewalls) != 1 || rep.Status == "" {
		t.Fatalf("json report (code %d): %v\n%s", code, err, out)
	}
}

// fleet stores the PAN-OS fixture as pa1 and writes an inventory
// protecting 10.0.0.0/16 behind trust; extra is appended to the inventory.
func fleet(t *testing.T, extra string) (store, inv string) {
	t.Helper()
	dir := t.TempDir()
	store = dir + "/snapshots"
	if code, out, errOut := run(t, "", "collect", "--store", store, "--name", "pa1", "--vendor", "paloalto", "--config", paloaltoConf); code != cli.ExitOK {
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
	if code != cli.ExitNotAllowed || !strings.Contains(out, "在 pa1 上执行") {
		t.Fatalf("code %d\n%s%s", code, out, errOut)
	}
	_, invWithStore := fleet(t, "store: snapshots\n")
	code, out, errOut = runEnv(t, map[string]string{"FIREMON_INVENTORY": invWithStore}, "", "search", "--src", "10.0.5.1", "--dst", "203.0.113.208", "--service", "udp 53", "--no-design")
	// udp/53 is identified as DNS (ADR 0017): the ssl/web-browsing rule
	// does not match it, so the result is a definite need, not undecided.
	if code != cli.ExitNotAllowed || strings.Contains(out, "命令") || !strings.Contains(out, "无策略放通（默认拒绝）") {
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
	if err := json.Unmarshal(resultJSON(t, "search", out), &rep); err != nil || len(rep.Firewalls) != 1 || len(rep.Firewalls[0].Scripts) == 0 || len(rep.Firewalls[0].Scripts[0].Rollback) == 0 {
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
	for _, want := range []string{"结论：需要新增策略", "被策略 block-bad 拒绝", "拒绝策略：策略 block-bad（第 1 条）", "⚠ 放在拒绝策略 block-bad 之前", "move rulebase security rules REQ-9 before block-bad"} {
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
	if !strings.Contains(verbose, "路径 untrust") {
		t.Fatalf("-v shows the paths:\n%s", verbose)
	}
}

// A fully matched request shows the rule that permits it and nothing to do.
func TestRun_CheckFullMatch(t *testing.T) {
	t.Parallel()
	code, out, errOut := run(t, "", "search", "-v", "--vendor", "hillstone", "--config", hillstoneConf, "--timezone", "UTC",
		"--src", "198.51.100.9", "--dst", "172.16.0.10", "--service", "tcp/443")
	want := "结论：完全命中\n\n■ lab-fw1：完全命中\n  配置依据：配置文件 " + hillstoneConf + "，指纹 <hash>\n  ✓ 已放通  198.51.100.9 -> 172.16.0.10 tcp/443\n      放通策略：策略 1 web-in（第 2 条）\n" +
		"      区域 untrust → dmz；源 任意；目的 web-servers（172.16.0.10、172.16.0.20-172.16.0.29）；服务 web（tcp/80、tcp/443、tcp/8080）；日志 会话结束\n  处置：无需变更\n"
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
		{paloaltoConf, "172.16.0.10", []string{"被发布：公网 198.51.100.80 tcp/80,tcp/8080 ⇒ 内部 172.16.0.10 tcp/8080  [NAT 规则 dnat-web（第 1 条），生效]"}},
		{paloaltoConf, "198.51.100.80", []string{"入站目的转换：公网 198.51.100.80 tcp/80,tcp/8080 ⇒ 内部 172.16.0.10 tcp/8080"}},
		{paloaltoConf, "172.16.0.11", []string{"[NAT 规则 static-web（第 3 条），被前面的规则 snat-out 完全覆盖，不会生效]", "被发布：公网 198.51.100.11 ⇒ 内部 172.16.0.11  [静态 NAT static-web，生效]"}},
		{hillstoneConf, "10.1.0.5", []string{"[NAT 规则 2（第 2 条），已禁用]"}},
		{hillstoneConf, "172.16.0.10", []string{"被发布：公网 198.51.100.80 tcp/80 ⇒ 内部 172.16.0.10 tcp/8080  [NAT 规则 1（第 1 条），生效]"}},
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
	code, out, errOut := run(t, "", "block", "--config", paloaltoConf, "--dst", "172.16.0.10", "--service", "443")
	for _, w := range []string{"需新增封堵策略", "新增策略 B-20261117-001", "set rulebase security rules B-20261117-001 action deny", "move rulebase security rules B-20261117-001 before"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q (code %d)\n%s%s", w, code, out, errOut)
		}
	}
	if code != cli.ExitNotAllowed {
		t.Errorf("a verified block is ready: code %d", code)
	}
	if code, _, _ := run(t, "", "block", "--config", paloaltoConf); code != cli.ExitUsage {
		t.Errorf("block without an address: code %d", code)
	}
}

func TestApplicationChangeReview(t *testing.T) {
	t.Parallel()
	for _, command := range []string{"search", "block"} {
		code, out, errOut := run(t, "", command, "--config", paloaltoConf, "--src", "10.0.7.1", "--dst", "172.16.0.40", "--service", "app:ping")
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
		if code != cli.ExitUsage || out != "" || !strings.Contains(diag, "未知帮助主题") || !strings.Contains(diag, "firemon --help") {
			t.Errorf("help %v: exit %d, stdout %q, stderr %q", topic, code, out, diag)
		}
	}
	if code, _, diag := runEnv(t, env, "", "collect", "--list"); code != cli.ExitUsage || diag == "" {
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
	code, out, errOut := run(t, "", "search", "--inventory", dir, "--timezone", "UTC",
		"--src", "198.51.100.9", "--dst", "172.16.0.10", "--service", "tcp/443")
	if code != cli.ExitOK || !strings.Contains(out, "结论：无需变更 —— 已有策略放通") {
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
	code, out, errOut = run(t, "", "converge", "--backup-dir", dir, "--timezone", "UTC", "--plan", "--out", out2)
	if code != cli.ExitOK || !strings.Contains(out, "已验证全部判定不变") || !strings.Contains(out, "HA 同步至") {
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
	code, out, errOut = run(t, "", "usage", "--inventory", dir, "--addr", "172.16.0.10")
	if code != cli.ExitOK || !strings.Contains(out, "结论：172.16.0.10 出现在 1 台防火墙") || !strings.Contains(out, "LAB-FW01") {
		t.Fatalf("fleet usage: %d\n%s%s", code, out, errOut)
	}
	code, out, errOut = run(t, "", "zones", "suggest", "--inventory", dir)
	if code != cli.ExitOK || !strings.Contains(out, "没有需要补充区域绑定的透明防火墙") {
		t.Fatalf("zones suggest: %d\n%s%s", code, out, errOut)
	}
}

func TestLocalHitCountersSkipCredentials(t *testing.T) {
	store := t.TempDir()
	path := filepath.Join(t.TempDir(), "hits.csv")
	if err := os.WriteFile(path, []byte("rule,hits\nallow-dns,17\n"), 0600); err != nil {
		t.Fatal(err)
	}
	base := []string{"hits", "--name", "test-fw", "--env-file", filepath.Join(t.TempDir(), "absent"), "--snapshot-store", store, "--json"}
	code, _, diag := run(t, "", append(base, "--offline")...)
	if code != cli.ExitError || !strings.Contains(diag, "hits of test-fw") {
		t.Fatalf("offline miss: %d %s", code, diag)
	}
	for _, flags := range [][]string{{"--file", path}, {"--show"}, {"--offline"}, {}, {"--live=false"}} {
		code, out, diag := run(t, "", append(base, flags...)...)
		var snap hits.Snapshot
		if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "hits", out), &snap) != nil || !snap.Taken.IsZero() ||
			snap.ImportedAt.IsZero() || len(snap.Counters) != 1 || snap.Counters[0].Rule != "allow-dns" || snap.Counters[0].Hits != 17 {
			t.Fatalf("read %v: exit %d, result %+v, diagnostic %s", flags, code, snap, diag)
		}
	}
	// Exporting an undated import retains its original receipt on import.
	original := "2025-01-01T12:00:00Z"
	doc := `{"schema":"firemon.hits.v1","result":{"firewall":"test-fw","imported_at":"` + original + `","counters":[]}}`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, diag := run(t, "", append(base, "--file", path)...)
	var snap hits.Snapshot
	if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "hits", out), &snap) != nil || !snap.Taken.IsZero() || snap.ImportedAt.Format(time.RFC3339) != original {
		t.Fatalf("round trip changed original time: %+v, exit %d, %s", snap, code, diag)
	}
}

func TestHistoricalSnapshotReadLeavesOriginalFiles(t *testing.T) {
	root := t.TempDir()
	common := []string{"--snapshot-store", root, "--env-file", filepath.Join(t.TempDir(), "absent.env")}
	code, _, diag := run(t, "", append([]string{"snapshot", "import", hillstoneConf, "--vendor", "hillstone", "--name", "fw"}, common...)...)
	if code != cli.ExitOK {
		t.Fatalf("import: %d %s", code, diag)
	}
	meta := filepath.Join(root, "fw", "meta.json")
	body, err := os.ReadFile(meta)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(body, &fields); err != nil {
		t.Fatal(err)
	}
	fields["model"] = 0
	stale, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(meta, stale, 0600); err != nil {
		t.Fatal(err)
	}
	code, _, diag = run(t, "", append([]string{"parse", "--snapshot-name", "fw", "--offline"}, common...)...)
	if code != cli.ExitOK {
		t.Fatalf("replay: %d %s", code, diag)
	}
	after, err := os.ReadFile(meta)
	if err != nil || !bytes.Equal(stale, after) {
		t.Fatalf("historical metadata changed: %v", err)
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
		{"cleanup", []string{"converge", "--plan"}, cli.ExitOK},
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

// An expired archive remains queryable without credentials until an operator
// requests collection. The diagnostic and JSON evidence refer to that read.
func TestEnvironmentReadsExistingEvidence(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	envDir := filepath.Join(home, ".gatework", "environments")
	if err := os.MkdirAll(envDir, 0o700); err != nil {
		t.Fatal(err)
	}
	inventory := "devices:\n  - {id: edge, mgmt: 192.0.2.10, platform: palo_alto}\n"
	if err := os.WriteFile(filepath.Join(envDir, "devices.yml"), []byte(inventory), 0o600); err != nil {
		t.Fatal(err)
	}
	profile := "inventory: devices.yml\nconfig_ttl: 1s\nruntime_ttl: 1s\nenv_file: unavailable.env\n"
	if err := os.WriteFile(filepath.Join(envDir, "lab.yml"), []byte(profile), 0o600); err != nil {
		t.Fatal(err)
	}
	d := device.Device{ID: "edge", Platform: "palo_alto", Mgmt: netip.MustParseAddr("192.0.2.10")}
	raw, err := os.ReadFile(paloaltoConf)
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, []byte("\nset deviceconfig system timezone Asia/Tokyo\n")...)
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	sum := evidence.DigestString(string(raw))
	backup := t.TempDir()
	path := filepath.Join(backup, "edge-"+d.Mgmt.String()+".txt")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, at, at); err != nil {
		t.Fatal(err)
	}
	runtime := t.TempDir()
	legacy, err := snapshot.Open(runtime)
	if err != nil {
		t.Fatal(err)
	}
	output := capture.Output{Command: paloalto.HitCountCommand, Raw: "allow-dns 17 - - - - -", RecordedAt: at}
	if _, err := legacy.Merge(t.Context(), capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{output}}); err != nil {
		t.Fatal(err)
	}
	for _, src := range []struct{ dir, kind string }{{backup, "configuration"}, {runtime, "runtime"}} {
		code, out, diag := run(t, "", "cache", "import", src.dir, "--environment", "lab", "--select", "id=edge", "--vendor", "paloalto", "--json")
		var result struct {
			Kind    string
			Devices int
			Updated int
		}
		if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "cache.import", out), &result) != nil || result.Kind != src.kind || result.Devices != 1 || result.Updated != 1 {
			t.Fatalf("import %s: exit %d, result %+v, diagnostic %s", src.kind, code, result, diag)
		}
	}
	code, out, diag := run(t, "", "cache", "status", "--environment", "lab", "--host", d.Mgmt.String(), "--json")
	var status struct {
		Devices []struct {
			Device        string
			Answers       int
			Configuration *archive.Head
		}
	}
	if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "cache.status", out), &status) != nil || len(status.Devices) != 1 ||
		status.Devices[0].Device != d.ID || status.Devices[0].Answers != 1 || status.Devices[0].Configuration == nil || !status.Devices[0].Configuration.Checked.Equal(at) {
		t.Fatalf("cache status: exit %d, status %+v, diagnostic %s", code, status, diag)
	}
	for _, flags := range [][]string{{}, {"--offline"}} {
		args := []string{"hits", "--environment", "lab", "--select", "id=edge", "--json"}
		code, out, diag := run(t, "", append(args, flags...)...)
		var doc struct {
			Freshness cache.Freshness
			Result    hits.Snapshot
		}
		if code != cli.ExitOK || diag != "" || json.Unmarshal([]byte(out), &doc) != nil || doc.Freshness.Receipt == nil ||
			doc.Freshness.Receipt.Source != cache.SourceStored || !doc.Freshness.Oldest.Equal(at) || !slices.Contains(doc.Freshness.Stale, "policy_hits") ||
			!doc.Result.Taken.Equal(at) || doc.Result.Firewall != d.ID || doc.Result.Host != d.Mgmt.String() ||
			len(doc.Result.Counters) != 1 || doc.Result.Counters[0].Hits != 17 {
			t.Fatalf("runtime evidence %v: exit %d, result %+v, diagnostic %s", flags, code, doc, diag)
		}
		_ = resultJSON(t, "hits", out)
	}
	for _, flags := range [][]string{{}, {"--timezone", "UTC"}} {
		var fingerprints []string
		for _, source := range [][]string{{"--config", path}, {"--environment", "lab", "--select", "id=edge"}} {
			args := append([]string{"parse", "--json"}, source...)
			code, out, diag := run(t, "", append(args, flags...)...)
			var result struct{ Fingerprint string }
			if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "parse", out), &result) != nil || result.Fingerprint == "" {
				t.Fatalf("policy fingerprint %v %v: exit %d, %s", source, flags, code, diag)
			}
			fingerprints = append(fingerprints, result.Fingerprint)
		}
		if fingerprints[0] != fingerprints[1] {
			t.Fatalf("file and archive fingerprints differ under %v: %v", flags, fingerprints)
		}
	}
	checkStoredCounterHistory(t, filepath.Join(home, ".local", "share", "gatework", "cache", "lab"), d, output)
	for _, tc := range [][]string{{"parse"}, {"audit", "--offline"}, {"usage", "--addr", "192.0.2.10"}} {
		code, output, diag := run(t, "", append(tc, "--environment", "lab", "--select", "id=edge", "--json")...)
		var doc struct {
			Freshness struct {
				archive.Observation
				Device, Environment string
			}
		}
		if code != cli.ExitOK || diag != "" || json.Unmarshal([]byte(output), &doc) != nil ||
			!doc.Freshness.Cached || doc.Freshness.Digest != sum || !doc.Freshness.RecordedAt.Equal(at) ||
			doc.Freshness.Device != d.ID || doc.Freshness.Environment != "lab" {
			t.Fatalf("%s: exit %d, freshness %+v, diagnostic %q", tc[0], code, doc.Freshness, diag)
		}
		_ = resultJSON(t, tc[0], output)
	}
}

func checkStoredCounterHistory(t *testing.T, cacheDir string, d device.Device, output capture.Output) {
	t.Helper()
	at := output.RecordedAt
	// Older runtime writers could store a successful answer from a session
	// whose close failed. Only that command at that instant loses confirmation.
	stored, err := snapshot.OpenDevice(cacheDir, d)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		command       string
		at            time.Time
		usable        bool
		unrelatedFail bool
	}{{output.Command, at, false, false}, {"show unrelated", at, true, false},
		{output.Command, at.Add(time.Second), true, false}, {output.Command, at, true, true}} {
		last := cache.Status{LastAttempt: at.Add(time.Minute), LastSuccess: at.Add(-time.Hour), Failure: failure.CodeClosed,
			Receipt: &cache.Receipt{Device: d, Source: cache.SourceCollected, Failure: failure.CodeClosed, Dimensions: []cache.DimensionReceipt{{
				Dimension: "policy_hits", Status: evidence.StatusComplete, Commands: []cache.CommandReceipt{{Command: tc.command, ObservedAt: tc.at}},
			}}}}
		if tc.unrelatedFail {
			last.Failure, last.Receipt.Failure = failure.CodeRejected, failure.CodeRejected
			last.Receipt.Dimensions = append(last.Receipt.Dimensions, cache.DimensionReceipt{Dimension: "routes", Status: evidence.StatusFailed,
				Commands: []cache.CommandReceipt{{Command: "show routes", ObservedAt: at, Failure: failure.CodeRejected}}})
		}
		if err := stored.SetStatus(t.Context(), d.Mgmt, last); err != nil {
			t.Fatal(err)
		}
		code, out, diag := run(t, "", "hits", "--environment", "lab", "--json")
		var doc struct {
			Result struct {
				Firewall    string
				Unconfirmed bool
				Counters    []hits.Counter
			}
			Freshness struct {
				cache.Freshness
				LastAttempt time.Time    `json:"last_attempt"`
				LastSuccess time.Time    `json:"last_success"`
				LastFailure failure.Code `json:"last_failure"`
			}
		}
		data := resultJSON(t, "hits", out)
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatal(err)
		}
		_, envelopeErr := hits.Decode(strings.NewReader(out), time.Time{}, time.Time{})
		_, rawErr := hits.Decode(bytes.NewReader(data), time.Time{}, time.Time{})
		if (code == cli.ExitOK) != tc.usable || (diag == "") != tc.usable || doc.Result.Unconfirmed == tc.usable ||
			(envelopeErr == nil) != tc.usable || (rawErr == nil) != tc.usable || len(doc.Result.Counters) != 1 ||
			doc.Result.Counters[0].Hits != 17 || doc.Result.Firewall != d.ID || doc.Freshness.Receipt == nil ||
			!doc.Freshness.LastSuccess.Equal(last.LastSuccess) || !doc.Freshness.LastAttempt.Equal(last.LastAttempt) || doc.Freshness.LastFailure != last.Failure ||
			(doc.Freshness.Failure == "") != tc.usable || (doc.Freshness.Receipt.Failure == "") != tc.usable {
			t.Fatalf("stored evidence confirmation %t: exit %d, diagnostic %s, observation %+v", tc.usable, code, diag, doc)
		}
	}
}
