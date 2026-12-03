package cli_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/gatework/firemon/internal/cli"
)

const (
	hillstoneConf = "../../vendors/hillstone/testdata/basic.conf"
	paloaltoConf  = "../../vendors/paloalto/testdata/basic.conf"
)

func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "firemon-cli-test-*")
	if err != nil {
		panic(err)
	}
	if err := os.Setenv("HOME", home); err != nil {
		panic(err)
	}
	code := m.Run()
	if err := os.RemoveAll(home); err != nil {
		panic(err)
	}
	os.Exit(code)
}

func run(t *testing.T, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	return runEnv(t, nil, stdin, args...)
}

// runEnv runs with an environment; the settings file is never the user's.
func runEnv(t *testing.T, env map[string]string, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	if at := slices.Index(args, fixtureDeviceConfig); at >= 0 {
		return runConfigFixture(t, env, stdin, args, at)
	}
	home := t.TempDir()
	settings := filepath.Join(home, "settings.yaml")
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

func TestOfflineParseLeavesDataRootUntouched(t *testing.T) {
	t.Parallel()
	data := filepath.Join(t.TempDir(), "data")
	env := map[string]string{"GATEWORK_DATA_HOME": data}
	parse := func() {
		t.Helper()
		for _, tc := range []struct{ flag, path, hostname string }{
			{"--device-config", paloaltoConf, "lab-pa1"},
			{"--cloud-snapshot", "../../testdata/cloudfw/vpc.json", "lab-vpc"},
		} {
			args := []string{"parse", tc.flag, tc.path, "--no-settings", "--json"}
			if tc.flag == "--device-config" {
				args = append(args, "--offline")
			}
			code, out, diag := runEnv(t, env, "", args...)
			if code != 0 || !strings.Contains(out, tc.hostname) || diag != "" {
				t.Fatalf("parse %s: exit %d, %s, %s", tc.flag, code, out, diag)
			}
		}
	}
	parse()
	if _, err := os.Stat(data); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("offline parse created a data directory: %v", err)
	}
	dir := filepath.Join(data, "environments", "default", "tools", "firemon", ".parsed")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	parse()
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("offline parse populated an existing cache: %v, %v", entries, err)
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
		{"parse", []string{"parse", "--vendor", "hillstone", fixtureDeviceConfig, hillstoneConf}, cli.ExitOK, "策略                5"},
		{"query allowed", []string{"search", "--vendor", "hillstone", fixtureDeviceConfig, hillstoneConf, "--timezone", "UTC",
			"--src", "198.51.100.9", "--dst", "172.16.0.10", "--service", "tcp/443"}, cli.ExitOK, "结论：无需变更。当前配置已放通申请流量"},
		{"query denied", []string{"search", "--vendor", "paloalto", fixtureDeviceConfig, paloaltoConf,
			"--src", "192.0.2.7", "--dst", "10.0.0.9", "--service", "tcp/443"}, cli.ExitNotAllowed, "置于策略 block-bad 之前"},
		{"vendor from the configuration", []string{"search", fixtureDeviceConfig, paloaltoConf,
			"--src", "192.0.2.7", "--dst", "10.0.0.9", "--service", "tcp/443"}, cli.ExitNotAllowed, "置于策略 block-bad 之前"},
		{"inconsistent return translation needs review", []string{"search", fixtureDeviceConfig, paloaltoConf,
			"--src", "203.0.113.9", "--dst", "172.16.0.11", "--service", "tcp/443", "--nat", "static", "--nat-ip", "198.51.100.11"}, cli.ExitUndecided, "静态 NAT 映射的回程源地址转换与请求不符"},
		{"same interface without zone evidence needs review", []string{"search", fixtureDeviceConfig, paloaltoConf,
			"--src", "10.0.0.5", "--dst", "10.0.0.9", "--service", "tcp/443"}, cli.ExitUndecided, "结论：需确认"},
		{"usage", []string{"usage", "--vendor", "paloalto", fixtureDeviceConfig, paloaltoConf, "--addr", "172.16.0.10"}, cli.ExitOK, "web-01"},
		{"design", []string{"search", "-vv", "--vendor", "paloalto", fixtureDeviceConfig, paloaltoConf,
			"--src", "10.0.7.0/24", "--dst", "172.16.0.40", "--service", "tcp/8443", "--from-zone", "trust", "--to-zone", "dmz", "--name", "req"},
			cli.ExitNotAllowed, "set rulebase security rules req action allow"},
		{"audit", []string{"audit", "--vendor", "hillstone", fixtureDeviceConfig, hillstoneConf}, cli.ExitOK, "未使用的地址对象"},
		{"unknown vendor", []string{"parse", "--vendor", "acme", fixtureDeviceConfig, hillstoneConf}, cli.ExitUsage, ""},
		{"vendor conflicts with backup", []string{"parse", "--vendor", "hillstone", fixtureDeviceConfig, paloaltoConf}, cli.ExitUsage, ""},
		{"change --plan rejects unbound files", []string{"change", "--plan", "--vendor", "hillstone", "--device-config", hillstoneConf,
			"--src", "10.0.0.1", "--dst", "10.0.0.2", "--service", "tcp/22"}, cli.ExitUsage, ""},
		{"missing traffic", []string{"search", "--vendor", "hillstone", fixtureDeviceConfig, hillstoneConf}, cli.ExitUsage, ""},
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
	code, out, errOut := run(t, "", "search", "--json", "--vendor", "paloalto", fixtureDeviceConfig, paloaltoConf,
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
	code, out, stderr := run(t, "", "search", fixtureDeviceConfig, paloaltoConf, "--host", "192.0.2.88", "--timezone", "UTC", "--json",
		"--src", "10.0.7.1", "--dst", "172.16.0.40,"+domain, "--service", "app:ssh", "--plan-out", dir)
	var got struct {
		Status    string
		Firewalls []struct {
			Artifact     string
			ChangeScopes []struct{ Dst string } `json:"change_scopes"`
		}
		Flows []struct{ Dst, Status string }
		Gaps  []struct{ Domain, Application string } `json:"unlocated_domains"`
	}
	if err := json.Unmarshal(resultJSON(t, "search", out), &got); err != nil {
		t.Fatalf("report: %v, exit %d, %s", err, code, stderr)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 || len(got.Firewalls) != 1 || filepath.Base(got.Firewalls[0].Artifact) != files[0].Name() ||
		len(got.Firewalls[0].ChangeScopes) != 1 || got.Firewalls[0].ChangeScopes[0].Dst != "172.16.0.40" || code != cli.ExitUndecided || got.Status != "indeterminate" ||
		len(got.Gaps) != 1 || got.Gaps[0].Domain != domain || got.Gaps[0].Application != "ssh" ||
		len(got.Flows) != 2 || got.Flows[0].Dst != "172.16.0.40" || got.Flows[1].Dst != domain || got.Flows[1].Status != "unlocated" {
		t.Fatalf("mixed request: report %+v, exit %d, files %v, err %v", got, code, files, err)
	}
}

func TestRun_CollectThenQuerySnapshot(t *testing.T) {
	t.Parallel()
	dir := firewallFiles(t, "pa1", paloaltoConf)
	env := firewallEnvironment(t, dir)
	code, out, errOut := runEnv(t, env, "", "snapshot", "list", "--json")
	if code != cli.ExitOK || string(resultJSON(t, "snapshot.list", out)) != "[]" {
		t.Fatalf("empty list: %d %s%s", code, out, errOut)
	}
	id := importSnapshot(t, env, dir)
	show := func() string {
		t.Helper()
		code, out, diag := runEnv(t, env, "", "snapshot", "show", id, "--json")
		if code != cli.ExitOK {
			t.Fatal(code, diag)
		}
		return string(resultJSON(t, "snapshot.show", out))
	}
	before := show()
	code, _, _ = runEnv(t, env, "", "collect", "--snapshot", id)
	if code != cli.ExitUsage || before != show() {
		t.Fatalf("collect rewrote immutable snapshot: %d", code)
	}
	code, out, errOut = runEnv(t, env, "", "snapshot", "list")
	if code != cli.ExitOK || strings.TrimSpace(out) != id {
		t.Fatalf("list: %d %s%s", code, out, errOut)
	}

	code, out, errOut = runEnv(t, env, "", "search", "-vv", "--snapshot", id,
		"--src", "10.0.0.5", "--dst", "203.0.113.208", "--service", "udp/53")
	if code != cli.ExitNotAllowed || !strings.Contains(out, "路径 trust(ethernet1/2) → untrust") {
		t.Fatalf("query snapshot: %d\n%s%s", code, out, errOut)
	}
	code, out, errOut = runEnv(t, env, "", "search", "--json", "--snapshot", id,
		"--src", "10.0.0.5", "--dst", "203.0.113.208", "--service", "udp/53")
	if code != cli.ExitNotAllowed || !strings.Contains(out, `"snapshot_id": "`+id+`"`) || !strings.Contains(out, `"recorded_at":`) || !strings.Contains(out, `"fingerprint":`) {
		t.Fatalf("snapshot evidence: %d\n%s%s", code, out, errOut)
	}
	code, _, _ = runEnv(t, env, "", "change", "--apply", id, "--snapshot", id)
	if code != cli.ExitUsage {
		t.Fatalf("apply cannot take a snapshot as a plan: %d", code)
	}
	for _, tt := range []struct {
		host string
		code int
	}{{"192.0.2.8", cli.ExitUsage}, {"::ffff:192.0.2.1", cli.ExitOK}} {
		code, _, errOut = runEnv(t, env, "", "parse", "--snapshot", id, "--host", tt.host)
		if code != tt.code {
			t.Fatalf("snapshot with host %s: %d %s", tt.host, code, errOut)
		}
	}
}

func TestRun_Locate(t *testing.T) {
	t.Parallel()
	env, id := importFirewallFiles(t, "hs1", hillstoneConf, "pa1", paloaltoConf)
	code, out, errOut := runEnv(t, env, "", "search", "-v", "--snapshot", id, "--src", "10.0.0.5", "--dst", "172.16.0.40", "--service", "tcp/8443", "--name", "req")
	if code != cli.ExitUndecided || !strings.Contains(out, "归属不唯一") || !strings.Contains(out, "pa1") || strings.Contains(out, "目标设备 pa1") {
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
	args := []string{"search", "--vendor", "hillstone", fixtureDeviceConfig, hillstoneConf, "--timezone", "UTC",
		"--src", "198.51.100.9", "--dst", "172.16.0.10", "--service", "tcp/8443"}
	if code, _, _ := run(t, "", args...); code != cli.ExitNotAllowed {
		t.Fatalf("default book: %d", code)
	}
	if code, out, _ := run(t, "", append(args, "--predefined-service", book)...); code != cli.ExitOK {
		t.Fatalf("device book: %d\n%s", code, out)
	}

	// Both members permit this ticket's explicit port. The PAN-OS member uses the translated address in its policy.
	peer, err := os.ReadFile(paloaltoConf)
	if err != nil {
		t.Fatal(err)
	}
	backupDir := firewallFiles(t, "edge", hillstoneConf, "peer", paloaltoConf)
	peerConfig := strings.Replace(string(peer), "rules web-in destination public-web", "rules web-in destination web-01", 1)
	if peerConfig == string(peer) {
		t.Fatal("PAN-OS fixture has no inbound web rule")
	}
	if err := os.WriteFile(filepath.Join(backupDir, "peer-192.0.2.2.txt"), []byte(peerConfig), 0600); err != nil {
		t.Fatal(err)
	}
	env, id := importFirewallDir(t, backupDir)
	settings := filepath.Join(dir, "firemon.yml")
	if err := os.WriteFile(settings, []byte("environment: lab\nsnapshot: "+id+"\ntimezone: America/New_York\n"), 0600); err != nil {
		t.Fatal(err)
	}
	env["FIREMON_CONFIG"] = settings
	call := func(args ...string) (int, string, string) {
		t.Helper()
		return runEnv(t, env, "", args...)
	}
	search := []string{"search", "--no-design", "--src", "198.51.100.9", "--dst", "172.16.0.10", "--from-zone", "untrust", "--to-zone", "dmz", "--json"}
	for _, source := range [][]string{{"--snapshot", id}, nil} {
		args := slices.Concat(search, source, []string{"--select", "id=edge", "--service", "ticket", "--predefined-service", book})
		code, out, diag := call(args...)
		if code != cli.ExitOK || !strings.Contains(string(resultJSON(t, "search", out)), `"status": "full-match"`) ||
			!strings.Contains(out, `"result": "tcp/8443"`) || !strings.Contains(out, id) {
			t.Fatalf("fixed evidence %v: %d %s%s", source, code, out, diag)
		}
	}
	code, out, diag := call("predefined-service", "--snapshot", id, "--select", "id=edge", "--predefined-service", book, "--json")
	var dump map[string][]string
	if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "predefined-service", out), &dump) != nil ||
		!slices.Equal(dump["TCP_8080"], []string{"udp/8080"}) || !slices.Equal(dump["TICKET"], []string{"tcp/8443"}) {
		t.Fatalf("predefined book including a locally shadowed service: %d %s%s", code, out, diag)
	}

	journal := t.TempDir()
	code, out, diag = call("change", "--plan", "--journal", journal, "--snapshot", id, "--select", "id=edge", "--predefined-service", book,
		"--src", "10.0.5.1", "--dst", "172.16.0.40", "--service", "ticket", "--json")
	type reviewedInputs struct {
		Digest, Snapshot, Baseline, Timezone string
		Book                                 map[string][]string `json:"service_overrides"`
	}
	var plan reviewedInputs
	if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "change.plan", out), &plan) != nil || len(plan.Digest) != 64 || plan.Snapshot != id ||
		plan.Baseline == "" || plan.Timezone != "America/New_York" || !slices.Equal(plan.Book["TICKET"], []string{"tcp/8443"}) {
		t.Fatalf("reviewed parser inputs: %d %s%s", code, out, diag)
	}

	// The same raw evidence can be reinterpreted. Reopening an issued approval must still reproduce its original parser inputs.
	if err := os.WriteFile(book, []byte(`{"TICKET":["tcp/443"],"Service-HTTPS":["tcp/8443"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, diag = call(append(slices.Clone(search), "--select", "id=edge", "--predefined-service", book, "--service", "ticket")...)
	if code != cli.ExitOK || !strings.Contains(out, `"result": "tcp/443"`) || !strings.Contains(out, id) {
		t.Fatalf("reparsed fixed evidence: %d %s%s", code, out, diag)
	}
	code, out, diag = call("change", "--show", plan.Digest, "--journal", journal, "--json")
	var original reviewedInputs
	if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "change.show", out), &original) != nil || !cmp.Equal(original, plan) {
		t.Fatalf("book edit changed the reviewed plan: %d %s%s", code, out, diag)
	}
	for _, override := range [][]string{{"--predefined-service", book}, {"--timezone", "UTC"}} {
		code, out, diag := call(append([]string{"change", "--apply", plan.Digest, "--confirm", plan.Digest, "--journal", journal}, override...)...)
		if code != cli.ExitUsage || out != "" || !strings.Contains(diag, override[0]) {
			t.Fatalf("approval accepted a different parser input %v: %d %s%s", override, code, out, diag)
		}
	}

	// Hillstone sees the operator's Service-HTTPS alone. The PAN-OS member also has service-https = tcp/443.
	base := []string{"--snapshot", id, "--predefined-service", book}
	code, out, diag = call(slices.Concat(search, base, []string{"--select", "id=edge", "--service", "service-https"})...)
	if code != cli.ExitNotAllowed || !strings.Contains(out, `"result": "tcp/8443"`) {
		t.Fatalf("single member's unambiguous name: %d %s%s", code, out, diag)
	}
	for _, args := range [][]string{
		slices.Concat(search, base, []string{"--service", "service-https,tcp/443"}),
		slices.Concat([]string{"block", "--dst", "172.16.0.10", "--service", "service-https", "--json"}, base),
	} {
		code, out, diag := call(args...)
		if code != cli.ExitUsage || !invalidMachineInput(out, diag) || strings.Contains(out+diag, "service-https") {
			t.Fatalf("conflicting device books: %d %s%s", code, out, diag)
		}
	}
	code, out, diag = call(slices.Concat(search, base, []string{"--service", "tcp/443"})...)
	if code != cli.ExitOK || !strings.Contains(string(resultJSON(t, "search", out)), `"status": "full-match"`) {
		t.Fatalf("explicit port with conflicting books: %d %s%s", code, out, diag)
	}
	csv := filepath.Join(dir, "tickets.csv")
	if err := os.WriteFile(csv, []byte("bad,198.51.100.9,172.16.0.10,service-https\ngood,198.51.100.9,172.16.0.10,tcp/443\n"), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, diag = call(slices.Concat([]string{"search", "--file", csv, "--json", "--no-design"}, base)...)
	var tickets []struct {
		Ticket struct {
			ID string `json:"ticket"`
		}
		Report *struct{ Status string }
		Error  string
	}
	if code != cli.ExitUsage || json.Unmarshal(resultJSON(t, "search", out), &tickets) != nil || len(tickets) != 2 || tickets[0].Error == "" ||
		tickets[1].Report == nil || tickets[1].Report.Status != "full-match" || tickets[0].Ticket.ID != "bad" || strings.Contains(diag, "service-https") || !strings.HasSuffix(strings.TrimSpace(diag), "invalid_arguments") {
		t.Fatalf("batch with one conflicting name: %d %s%s", code, out, diag)
	}
}

func TestRun_Check(t *testing.T) {
	t.Parallel()
	env, id, inv := fleet(t)
	artifacts := t.TempDir()
	code, out, errOut := runEnv(t, env, "", "search", "-vv", "--snapshot", id, "--topology", inv, "--plan-out", artifacts,
		"--src", "10.0.5.0 255.255.255.0，172.31.0.9", "--dst", "203.0.113.208", "--service", "53/udp", "--name", "REQ-7")
	if code != cli.ExitUndecided || !strings.HasPrefix(out, "结论：需确认") {
		t.Fatalf("one source is outside inventory coverage: code %d\n%s%s", code, out, errOut)
	}
	if files, err := os.ReadDir(artifacts); err != nil || len(files) != 1 {
		t.Fatalf("expected only the qualified slice to be exported, got %v: %v", files, err)
	}
	for _, want := range []string{"结论：", "■ pa1(192.0.2.1)：", "受保护网段未覆盖：源 172.31.0.9", "地址+掩码已转换为网段", "目标设备 pa1"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q (code %d)\n%s%s", want, code, out, errOut)
		}
	}
	for _, format := range []string{"text", "markdown"} {
		code, brief, diag := runEnv(t, env, "", "search", "--snapshot", id, "--topology", inv,
			"--src", "10.0.5.0/24,172.31.0.9", "--dst", "203.0.113.208", "--service", "udp/53", "--format", format)
		review := strings.Index(brief, "172.31.0.9 → 203.0.113.208 udp/53")
		qualified := strings.Index(brief, "已验证范围：10.0.5.0/24 → 203.0.113.208 udp/53")
		commands := strings.Index(brief, "变更命令：pa1")
		if code != cli.ExitUndecided || review < 0 || qualified <= review || commands <= qualified ||
			!strings.Contains(brief[review:qualified], "归属待核实") || strings.Contains(brief, "访问判定") {
			t.Fatalf("%s: review and executable scopes: %d %s%s", format, code, brief, diag)
		}
	}
	code, out, _ = runEnv(t, env, "", "search", "--json", "--snapshot", id, "--topology", inv, "--src", "10.0.5.1", "--dst", "203.0.113.208", "--service", "udp 53")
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

// fleet imports a PAN-OS firewall and binds its protected trust network.
func fleet(t *testing.T) (map[string]string, string, string) {
	t.Helper()
	env, id := importFirewallFiles(t, "pa1", paloaltoConf)
	inv := filepath.Join(t.TempDir(), "topology.yaml")
	if err := os.WriteFile(inv, []byte("firewalls:\n  - name: pa1\n    protected:\n      - zone: trust\n        networks: [10.0.0.0/16]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return env, id, inv
}

// The everyday question needs only --src, --dst and --service: the store
// and inventory come from the environment, or the inventory names the store.
func TestRun_CheckDefaults(t *testing.T) {
	t.Parallel()
	env, id, inv := fleet(t)
	env["FIREMON_TOPOLOGY"] = inv
	settings := filepath.Join(t.TempDir(), "firemon.yml")
	if err := os.WriteFile(settings, []byte("environment: lab\nsnapshot: "+id+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	env["FIREMON_CONFIG"] = settings
	code, out, errOut := runEnv(t, env, "", "search", "-v", "--src", "10.0.5.1", "--dst", "203.0.113.208", "--service", "udp 53")
	if code != cli.ExitNotAllowed || !strings.Contains(out, "目标设备 pa1") {
		t.Fatalf("code %d\n%s%s", code, out, errOut)
	}
	code, out, errOut = runEnv(t, env, "", "search", "--offline", "--src", "10.0.5.1", "--dst", "203.0.113.208", "--service", "udp 53", "--no-design")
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
	args := []string{"search", "-v", "--vendor", "paloalto", fixtureDeviceConfig, paloaltoConf, "--src", "192.0.2.7", "--dst", "10.0.0.9", "--service", "tcp/443", "--name", "REQ-9"}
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
	env, id := importFirewallFiles(t, "edge", hillstoneConf)
	code, out, errOut := runEnv(t, env, "", "search", "-v", "--snapshot", id, "--host", "192.0.2.1", "--timezone", "UTC",
		"--src", "198.51.100.9", "--dst", "172.16.0.10", "--service", "tcp/443")
	want := "结论：无需变更。当前配置已放通申请流量\n\n■ lab-fw1(192.0.2.1)：完全命中\n  配置依据：快照 " + id + "，指纹 <hash>\n" +
		`  ✓ 已放通  198.51.100.9 -> 172.16.0.10 tcp/443
      放通策略：策略 1 web-in（第 2 条）

  引用对象
    地址 web-servers = 172.16.0.10、172.16.0.20-172.16.0.29
    服务 HTTP = tcp/80
    服务 HTTPS = tcp/443
    服务 TCP_8080 = tcp/8080
    服务组 web = HTTP、HTTPS、TCP_8080

  命中放通策略
    ID：1  名称：web-in  顺序：第 2 条
      动作：放通（已启用）
      区域：untrust → dmz
      源地址：Any（0.0.0.0/0、::/0）
      目的地址：web-servers
      服务：web  应用：任意
      时间：永久  日志：会话结束

    配置原文 · 策略 1 web-in
      本次命中流量（源 → 目的，协议/端口）
        198.51.100.9 → 172.16.0.10 tcp/443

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
		{paloaltoConf, "172.16.0.10", []string{"被发布：公网 198.51.100.80 tcp/80,tcp/8080 ⇒ 内部 172.16.0.10 tcp/8080  [NAT 规则 dnat-web（第 1 条），区域 untrust → untrust，部分流量已命中，其余需确认]"}},
		{paloaltoConf, "198.51.100.80", []string{"入站目的转换：公网 198.51.100.80 tcp/80,tcp/8080 ⇒ 内部 172.16.0.10 tcp/8080"}},
		{paloaltoConf, "172.16.0.11", []string{"[NAT 规则 static-web（第 3 条），区域 dmz → untrust，查询范围被前面的规则 snat-out 完全覆盖]", "被发布：公网 198.51.100.11 ⇒ 内部 172.16.0.11  [静态 NAT static-web（第 3 条），内部源区域 任意，映射可见区域 untrust，部分流量已命中，其余需确认]"}},
		{hillstoneConf, "10.1.0.5", []string{"[NAT 规则 2（第 2 条），区域 任意 → 任意，已禁用]"}},
		{hillstoneConf, "172.16.0.10", []string{"被发布：公网 198.51.100.80 tcp/80 ⇒ 内部 172.16.0.10 tcp/8080  [NAT 规则 1（第 1 条），区域 任意 → 任意，已启用，未发现完整遮蔽]"}},
	} {
		code, out, errOut := run(t, "", "nat", fixtureDeviceConfig, tt.conf, "--ip", tt.ip)
		for _, w := range tt.want {
			if code != cli.ExitOK || !strings.Contains(out, w) {
				t.Errorf("%s %s: missing %q (code %d)\n%s%s", tt.conf, tt.ip, w, code, out, errOut)
			}
		}
	}
	// The public address of a source translation is not "translated when
	// it goes out" by a rule for traffic from the inside.
	_, out, _ := run(t, "", "nat", fixtureDeviceConfig, paloaltoConf, "--ip", "198.51.100.80")
	if strings.Contains(out, "出访源转换") {
		t.Errorf("an inside source rule listed for a public address:\n%s", out)
	}
}

// block denies traffic on every firewall with a verified rule placed
// before the first rule that may match it.
func TestRun_Block(t *testing.T) {
	t.Parallel()
	args := []string{"block", fixtureDeviceConfig, paloaltoConf, "--host", "192.0.2.88", "--dst", "172.16.0.10", "--service", "443"}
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
	if code, _, _ := run(t, "", "block", fixtureDeviceConfig, paloaltoConf); code != cli.ExitUsage {
		t.Errorf("block without an address: code %d", code)
	}
}

func TestBlockAlreadyDeniedShowsOriginalRule(t *testing.T) {
	t.Parallel()
	const rule = "set rulebase security rules quarantine source 192.0.2.0/24\n" +
		"set rulebase security rules quarantine action drop\n" +
		"set rulebase security rules quarantine log-end yes"
	path := filepath.Join(t.TempDir(), "edge.conf")
	if err := os.WriteFile(path, []byte("set zone trust network layer3 ethernet1/1\n"+rule+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, diag := run(t, "", "block", fixtureDeviceConfig, path, "--src", "192.0.2.7", "--service", "443")
	native := expectedNativeText(strings.Split(rule, "\n"), "    ")
	if code != cli.ExitOK || strings.Count(out, native) != 1 || !strings.Contains(out, "命中拒绝策略") ||
		strings.Contains(out, "引用对象") || strings.Contains(out, "变更命令") {
		t.Fatalf("explicit deny from the snapshot: %d %s%s", code, out, diag)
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
	env, id := importFirewallDir(t, backups)
	args := []string{"block", "--snapshot", id, "--dst", "198.51.100.22", "--service", "tcp/443"}
	code, out, diag := runEnv(t, env, "", args...)
	if code != cli.ExitUndecided || !strings.Contains(out, "待执行 1，需复核 1") {
		t.Fatalf("mixed result: %d %s %s", code, out, diag)
	}
	code, out, diag = runEnv(t, env, "", append(args, "--plan-out", plans, "--format", "json")...)
	var rows []struct {
		Disposition string
		Artifact    string
		Reason      string `json:"review_reason"`
	}
	if code != cli.ExitUndecided || json.Unmarshal(resultJSON(t, "block", out), &rows) != nil || len(rows) != 2 ||
		rows[0].Disposition != "planned" || rows[0].Artifact == "" || rows[1].Disposition != "review" || rows[1].Artifact != "" || rows[1].Reason == "" {
		t.Fatalf("incomplete results: %d %s %s", code, out, diag)
	}
}

func TestApplicationChangeReview(t *testing.T) {
	t.Parallel()
	for _, command := range []string{"search", "block"} {
		code, out, errOut := run(t, "", command, "-vv", fixtureDeviceConfig, paloaltoConf, "--src", "10.0.7.1", "--dst", "172.16.0.40", "--service", "app:ping")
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
	for _, args := range [][]string{{"help", "search"}, {"help", "cache", "import"}, {"completion", "zsh"}, {"search", "--help"}} {
		code, out, diag := runEnv(t, env, "", args...)
		if code != cli.ExitOK || out == "" || diag != "" {
			t.Errorf("%v: exit %d, stderr %q", args, code, diag)
		}
	}
	for _, topic := range [][]string{{"absent"}, {"search", "absent"}, {"zones", "absent"}} {
		code, out, diag := runEnv(t, env, "", append([]string{"help"}, topic...)...)
		if code != cli.ExitUsage || out != "" || !strings.Contains(diag, "未知帮助主题") || !strings.Contains(diag, strings.Join(topic, " ")) {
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
		"LAB-SW01-192.0.2.3.txt": []byte("sysname LAB-SW01\n"), "notes.txt": []byte("x"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env, id := importFirewallDir(t, dir)
	code, out, errOut := runEnv(t, env, "", "search", "--snapshot", id, "--timezone", "UTC",
		"--src", "198.51.100.9", "--dst", "172.16.0.10", "--service", "tcp/443")
	if code != cli.ExitOK || !strings.Contains(out, "结论：无需变更。当前配置已放通申请流量") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	if !strings.Contains(errOut, "载入 2 台防火墙（1 个集群）") {
		t.Errorf("summary missing: %s", errOut)
	}
	for _, cmd := range []string{"health", "converge"} {
		code, out, diag := runEnv(t, env, "", cmd, "--snapshot", id, "--cluster", "LAB,absent", "--json")
		if code != cli.ExitUsage || !invalidMachineInput(out, diag) || strings.Contains(out, "absent") {
			t.Fatalf("%s accepted a partial cluster selection: %d %s %s", cmd, code, out, diag)
		}
	}
	out2 := t.TempDir()
	code, out, errOut = runEnv(t, env, "", "converge", "plan", "--snapshot", id, "--timezone", "UTC", "--out", out2)
	if code != cli.ExitOK || !strings.Contains(out, "已验证全部判定不变") || !strings.Contains(out, "其他登记成员") {
		t.Fatalf("converge with a backup directory: %d\n%s%s", code, out, errOut)
	}
	files, _ := filepath.Glob(filepath.Join(out2, "*-cleanup.txt"))
	if len(files) != 1 || !strings.Contains(files[0], "LAB-FW01-cleanup.txt") {
		t.Fatalf("cleanup files %v", files)
	}
	settings := filepath.Join(t.TempDir(), "fleet settings.yml")
	if err := os.WriteFile(settings, []byte("timezone: Asia/Shanghai\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = runEnv(t, env, "", "health", "--settings", settings, "--snapshot", id, "--timezone", "UTC")
	if !strings.Contains(out, "firemon converge --settings '"+settings+"' --timezone 'UTC'") {
		t.Errorf("follow-up command lost report settings: %s", out)
	}
	if code != cli.ExitOK || !strings.Contains(out, "物理成员 2 台，评估对象 1 个，策略 5 条") || !strings.Contains(out, "健康分") {
		t.Fatalf("health: %d\n%s%s", code, out, errOut)
	}
	code, out, errOut = runEnv(t, env, "", "usage", "--snapshot", id, "--addr", "172.16.0.10")
	if code != cli.ExitOK || !strings.Contains(out, "结论：172.16.0.10 涉及 1 个防火墙或 HA 集群") || !strings.Contains(out, "LAB-FW01") {
		t.Fatalf("fleet usage: %d\n%s%s", code, out, errOut)
	}
	code, out, errOut = runEnv(t, env, "", "zones", "suggest", "--snapshot", id)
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
			args := slices.Concat(tc.args, []string{fixtureDeviceConfig, paloaltoConf, "--host", "192.0.2.88", "--timezone", "UTC", "--plan-out", dir, "--json"})
			code, _, e := run(t, "", args...)
			files, err := filepath.Glob(filepath.Join(dir, "*.json"))
			if code != tc.code || err != nil || len(files) != 1 {
				t.Fatalf("export (%d, %d files): %s %v", code, len(files), e, err)
			}
			code, s, e := run(t, "", "change", "--show", files[0], "--json")
			if code != cli.ExitOK || !strings.Contains(s, "192.0.2.88") || !strings.Contains(s, `"rollback"`) || !strings.Contains(s, `"commit"`) {
				t.Fatalf("offline preview (%d): %s %s", code, s, e)
			}
			preview := []string{"change", "--show", files[0]}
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
			var export struct{ Digest string }
			body, err := os.ReadFile(files[0])
			if err != nil || json.Unmarshal(body, &export) != nil || len(export.Digest) != 64 {
				t.Fatal("invalid exported digest", err)
			}
			for _, extra := range [][]string{{"--host", "192.0.2.89"}, {"--src", "any"}, {"--vendor", "hillstone"}} {
				args := append([]string{"change", "--apply", export.Digest, "--confirm", export.Digest, "--plan-file", files[0], "--journal", t.TempDir()}, extra...)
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
	code, _, stderr := run(t, "", "search", "--file", tickets, fixtureDeviceConfig, paloaltoConf, "--host", "192.0.2.88", "--timezone", "UTC", "--plan-out", dir)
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
		{"search", "--device-config 文本", "--snapshot-name "},
		{"collect", "--select 列表", "--device-config "},
		{"cache import", "--dry-run", "--ssh-user "},
		{"snapshot list", "--environment 文本", "--ssh-user "},
		{"hits import", "--file 文本", "--ssh-user "},
		{"hits show", "--name 文本", "--file "},
		{"health", "--format 文本", "--plan-out "},
		{"converge", "--min-window 时长", "--plan-out "},
		{"converge plan", "--plan-out 文本", "--confirm "},
		{"change", "--confirm 文本", "--refresh-snapshot "},
		{"settings show", "--format 文本", "--device-config "},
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
		{"--device-config", paloaltoConf, "parse", "--format", "json"},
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
		{"--offline", "collect", "--name", "unused"},
		{"--offline", "hits", "show", "--name", "unused"},
		{"settings", "validate", "--no-settings"},
		{"health", "--format", "markdown", "--json"},
	} {
		code, out, diag := run(t, "", args...)
		if slices.Contains(args, "--json") {
			if code != cli.ExitUsage || !invalidMachineInput(out, diag) {
				t.Errorf("invalid machine options %v: %s%s", args, out, diag)
			}
			continue
		}
		if code != cli.ExitUsage || out != "" || strings.Contains(diag, "找不到文件") {
			t.Errorf("expected rejection before reading input %v: %d %s%s", args, code, out, diag)
		}
	}
}

func invalidMachineInput(out, diag string) bool {
	var doc struct {
		Result json.RawMessage
		Issues []struct{ Code string }
	}
	return json.Unmarshal([]byte(out), &doc) == nil && string(doc.Result) == "null" && len(doc.Issues) == 1 && doc.Issues[0].Code == "invalid_arguments" && strings.HasSuffix(strings.TrimSpace(diag), "invalid_arguments")
}
