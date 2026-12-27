package cli_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/store/archive"
	"github.com/gatework/netops/store/snapshot"

	"github.com/gatework/firemon/internal/cli"
	"github.com/gatework/firemon/vendors/hillstone"
)

func TestFixedReadModes(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	missing := filepath.Join(t.TempDir(), "missing")
	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{"parse", "--device-config", hillstoneConf, "--offline", "--environment", "absent", "--env-file", missing}, cli.ExitOK},
		{[]string{"search", fixtureDeviceConfig, hillstoneConf, "--offline", "--resolve", "--src", "198.51.100.9", "--dst", "lab.invalid", "--service", "tcp/443"}, cli.ExitUsage},
		{[]string{"parse", "--snapshot", "named", "--live"}, cli.ExitUsage},
		{[]string{"hits", "show", "--name", "named", "--live"}, cli.ExitUsage},
		{[]string{"snapshot", "list", "--live"}, cli.ExitUsage},
		{[]string{"deploy", "--apply", "--environment", "absent"}, cli.ExitUsage},
		{[]string{"parse", "--vendor", "hillstone", "--offline", "--backup-dir", t.TempDir(), "--host", "127.0.0.1"}, cli.ExitUsage},
	} {
		code, _, diag := run(t, "", tc.args...)
		if code != tc.code {
			t.Errorf("%v: %d %s", tc.args, code, diag)
		}
	}
}

func TestCollectEnvironmentDiagnostics(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	profiles := filepath.Join(root, "environments")
	if err := os.Mkdir(profiles, 0o700); err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(root, "firemon.yml")
	if err := os.WriteFile(settings, []byte("topology: topology.yml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(profiles, "empty.yml")
	if err := os.WriteFile(empty, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"HOME": root, "GATEWORK_CONFIG_HOME": root, "FIREMON_CONFIG": settings}
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{nil, []string{profiles, "inventory", "firemon collect"}},
		{[]string{"--select", "id=edge", "--env-file", filepath.Join(root, "missing.env")}, []string{profiles, "inventory"}},
		{[]string{"--environment", "empty"}, []string{empty, "inventory"}},
		{[]string{"--offline"}, []string{"--offline", "firemon cache import"}},
		{[]string{"--snapshot-out", "observation.json"}, []string{"--snapshot-out", "云策略表"}},
	} {
		code, out, diag := runEnv(t, env, "", append([]string{"collect"}, tc.args...)...)
		if code != cli.ExitUsage || out != "" {
			t.Fatalf("collect %v: exit %d, stdout %q, stderr %q", tc.args, code, out, diag)
		}
		for _, fragment := range tc.want {
			if !strings.Contains(diag, fragment) {
				t.Errorf("collect %v: missing %q in %q", tc.args, fragment, diag)
			}
		}
	}
}

func TestCacheStatusSelection(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, bootstrap.ConfigHome, "environments")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"lab.yml":     "inventory: devices.yml\nenv_file: missing.env\n",
		"devices.yml": "devices:\n  - {id: east, mgmt: 192.0.2.1, site: dc, platform: hillstone}\n  - {id: west, mgmt: 192.0.2.2, site: dc, platform: palo_alto}\n  - {id: switch, mgmt: 192.0.2.3, site: dc, platform: cisco_ios}\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, out, diag := run(t, "", "cache", "status", "--environment", "lab", "--select", "site=dc", "--vendor", "paloalto", "--format", "json")
	var doc struct {
		Result struct {
			Environment string
			Devices     []struct {
				ID string `json:"device"`
			}
		}
	}
	if code != cli.ExitOK || json.Unmarshal([]byte(out), &doc) != nil || doc.Result.Environment != "lab" || len(doc.Result.Devices) != 1 || doc.Result.Devices[0].ID != "west" {
		t.Fatalf("cache status: %d %s%s", code, out, diag)
	}
	for _, selector := range [][]string{{"--environment", "lab", "--select="}, {"--environment="}} {
		code, out, diag := run(t, "", append([]string{"cache", "status"}, selector...)...)
		if code != cli.ExitUsage || out != "" || !strings.Contains(diag, strings.Split(selector[len(selector)-1], "=")[0]) {
			t.Fatalf("empty selector %v broadened the cache scope: %d %s%s", selector, code, out, diag)
		}
	}
	// An explicitly selected environment wins over a malformed default profile.
	if err := os.WriteFile(filepath.Join(dir, "default.yml"), []byte("invalid-profile: true"), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, diag = run(t, "", "cache", "status", "--environment", "lab", "--select", "id=west", "--json")
	if code != cli.ExitOK || json.Unmarshal([]byte(out), &doc) != nil || len(doc.Result.Devices) != 1 || doc.Result.Devices[0].ID != "west" {
		t.Fatalf("explicit environment lost selection: %d %s%s", code, out, diag)
	}

}

func TestEnvironmentEvidence(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, bootstrap.ConfigHome, "environments")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"lab.yml": "inventory: devices.yml\nenv_file: missing.env\nconfig_ttl: 1ns\nruntime_ttl: 1h\n", "devices.yml": "devices:\n  - {id: fw, mgmt: 127.0.0.1, platform: hillstone}\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	env := bootstrap.Env{Home: home}
	profile, err := env.ReadEnvironment(t.Context(), "lab", "")
	if err != nil {
		t.Fatal(err)
	}
	dev := device.Device{ID: "fw", Mgmt: netip.MustParseAddr("127.0.0.1"), Platform: "hillstone"}
	configs, err := archive.Open(filepath.Join(profile.CacheDir, "configurations"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(hillstoneConf)
	if err != nil {
		t.Fatal(err)
	}
	_, err = configs.ObserveSession(t.Context(), dev, "", cache.ModeLive, time.Hour, func(context.Context) (archive.ReadResult, error) {
		return archive.ReadResult{Text: string(raw), ObservedAt: time.Date(2026, 11, 16, 10, 0, 0, 0, time.UTC)}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	store, err := snapshot.OpenDevice(profile.CacheDir, dev)
	if err != nil {
		t.Fatal(err)
	}
	seen := time.Now().UTC()
	checkEvidence(t, []string{"search", "--offline", "--src", "198.51.100.9", "--dst", "172.16.0.10", "--service", "tcp/443"}, 0, cache.SourceStored, false)
	t.Run("search with missing member", func(t *testing.T) {
		path := filepath.Join(dir, "devices.yml")
		original, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.WriteFile(path, original, 0600); err != nil {
				t.Error(err)
			}
		})
		if err := os.WriteFile(path, append(original, []byte("  - {id: missing, mgmt: 127.0.0.2, platform: hillstone}\n")...), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"search", "--src", "198.51.100.9", "--dst", "172.16.0.10", "--service", "443"}
		code, body, diag := run(t, "", append(args, "--json")...)
		var doc struct {
			Result struct {
				NeedsReview bool `json:"needs_review"`
				Firewalls   []struct {
					Cluster         string                `json:"cluster_id"`
					EvaluatedMember struct{ Name string } `json:"evaluated_member"`
				}
			}
			Freshness []struct{ Device, Source string }
		}
		if code != cli.ExitUndecided || json.Unmarshal([]byte(body), &doc) != nil || !doc.Result.NeedsReview ||
			len(doc.Result.Firewalls) != 1 || doc.Result.Firewalls[0].EvaluatedMember.Name != dev.ID || doc.Result.Firewalls[0].Cluster != "" || len(doc.Freshness) != 2 ||
			doc.Freshness[1].Device != "missing" || doc.Freshness[1].Source != string(cache.SourceUnavailable) {
			t.Fatalf("partial policy search: exit %d, stdout %s, stderr %s", code, body, diag)
		}
		code, body, diag = run(t, "", args...)
		if code != cli.ExitUndecided || !strings.Contains(body, "缺少设备配置：missing") || !strings.Contains(body, "rule id") {
			t.Fatalf("partial text search: exit %d\n%s\n%s", code, body, diag)
		}
		nat := []string{"nat", "--ip", "172.16.0.10"}
		code, body, diag = run(t, "", nat...)
		if code != cli.ExitUndecided || !strings.Contains(body, "missing") || !strings.Contains(body, "198.51.100.80") {
			t.Fatalf("NAT with one missing member: %d %s%s", code, body, diag)
		}
		topology := filepath.Join(t.TempDir(), "topology.yaml")
		data := "firewalls:\n  - {name: fw, host: 127.0.0.1, cluster: edge, role: active}\n  - {name: standby, host: 127.0.0.3, cluster: edge, role: backup}\n"
		if err := os.WriteFile(topology, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		code, body, diag = run(t, "", append(args, "--topology", topology, "--json")...)
		if code != cli.ExitOK || json.Unmarshal([]byte(body), &doc) != nil || len(doc.Freshness) != 1 || doc.Freshness[0].Device != dev.ID || len(doc.Result.Firewalls) != 1 || doc.Result.Firewalls[0].Cluster != "edge" {
			t.Fatalf("topology search: %d %s %s", code, body, diag)
		}
		code, body, diag = run(t, "", append(nat, "--topology", topology)...)
		if code != cli.ExitOK || !strings.Contains(body, "198.51.100.80") || strings.Contains(body+diag, "missing") {
			t.Fatalf("NAT included a device outside its topology: %d %s%s", code, body, diag)
		}

	})
	checkDefaultSearch(t, dir, dev.ID)
	checkEvidence(t, []string{"parse", "--offline"}, 0, cache.SourceStored, false)
	checkNATFollowup(t, dev)
	checkEvidence(t, []string{"nat", "--ip", "192.0.2.1"}, 0, cache.SourceStored, false)
	checkEvidence(t, []string{"parse", "--live"}, cli.ExitError, cache.SourceUnavailable, true)
	checkEvidence(t, []string{"hits", "collect", "--offline"}, cli.ExitError, cache.SourceUnavailable, true)
	checkEvidence(t, []string{"hits", "collect"}, cli.ExitError, cache.SourceUnavailable, true)
	for _, code := range []failure.Code{failure.CodeIncomplete, failure.CodeUnset} {
		_, err := store.Merge(t.Context(), capture.Capture{Host: dev.Mgmt, Outputs: []capture.Output{{Command: hillstone.HitCountCommand, Raw: "rule id 3 hit count 5", RecordedAt: seen, Failure: code}}})
		if err != nil {
			t.Fatal(err)
		}
		if code != "" {
			checkEvidence(t, []string{"hits", "collect", "--offline"}, cli.ExitError, cache.SourceStored, true)
		} else {
			checkEvidence(t, []string{"hits", "collect", "--offline"}, 0, cache.SourceStored, false)
		}
	}
	checkEvidence(t, []string{"hits", "collect"}, 0, cache.SourceReused, false)
	if err := os.WriteFile(filepath.Join(dir, "lab.yml"), []byte("inventory: devices.yml\nenv_file: missing.env\nruntime_ttl: 1ns\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if checkEvidence(t, []string{"hits", "collect"}, 0, cache.SourceFallback, true) {
		t.Fatal("skipped credential lookup reported an online attempt")
	}
	configureFailedRefresh(t, dir)
	if !checkEvidence(t, []string{"hits", "collect"}, 0, cache.SourceFallback, true) {
		t.Fatal("missing failed online attempt")
	}
	checkEvidence(t, []string{"hits", "collect", "--live"}, cli.ExitError, cache.SourceUnavailable, true)
}

// Reopen the actual command printed for a published port. A cached NAT
// investigation must keep its member and archive even without SSH credentials.
func checkDefaultSearch(t *testing.T, dir, deviceID string) {
	t.Helper()
	// The ordinary query selects the sole environment and uses its last observation even past the TTL.
	args := []string{"search", "--src", "198.51.100.9", "--dst", "172.16.0.10", "--service", "443", "--json"}
	verifyDefault := func(env map[string]string) {
		t.Helper()
		code, out, diag := runEnv(t, env, "", args...)
		var doc struct {
			Freshness []struct{ Device, Environment, Source string }
		}
		if code != cli.ExitOK || json.Unmarshal([]byte(out), &doc) != nil || len(doc.Freshness) != 1 ||
			doc.Freshness[0].Device != deviceID || doc.Freshness[0].Environment != "lab" || doc.Freshness[0].Source != string(cache.SourceStored) {
			t.Fatalf("ordinary policy search: exit %d, evidence %+v, stderr %s", code, doc.Freshness, diag)
		}
	}
	verifyDefault(nil)
	if err := os.WriteFile(filepath.Join(dir, "east.yml"), []byte("inventory: devices.yml\nenv_file: missing.env\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if code, out, diag := run(t, "", args...); code != cli.ExitUsage || !invalidMachineInput(out, diag) || strings.Contains(out, "firemon.yml") {
		t.Fatalf("ambiguous environment: %d %s %s", code, out, diag)
	}
	if err := os.WriteFile(filepath.Join(dir, "default.yml"), []byte("inventory: devices.yml\nenv_file: missing.env\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if code, out, diag := run(t, "", args...); code != cli.ExitError || !strings.Contains(out, `"default"`) || !strings.Contains(out, `"unavailable"`) {
		t.Fatalf("empty default environment: %d %s %s", code, out, diag)
	}
	if code, _, diag := run(t, "", args[:len(args)-1]...); code != cli.ExitError || !strings.Contains(diag, "firemon collect") {
		t.Fatalf("empty environment recovery: %d %s", code, diag)
	}
	verifyDefault(map[string]string{"GATEWORK_ENVIRONMENT": "lab"})
}

func checkNATFollowup(t *testing.T, dev device.Device) {
	t.Helper()
	rc, out, diag := run(t, "", "nat", "--environment", "lab", "--offline", "--select", "id="+dev.ID, "--ip", "172.16.0.10", "--service", "tcp/8080", "--src", "203.0.113.1", "-v")
	if rc != cli.ExitOK {
		t.Fatalf("NAT lookup %d: %s", rc, diag)
	}
	var next string
	for line := range strings.Lines(out) {
		if _, value, ok := strings.Cut(line, "访问复核："); ok && strings.Contains(value, "198.51.100.80") {
			next = strings.TrimSpace(value)
			break
		}
	}
	if !strings.Contains(next, "--offline") || !strings.Contains(next, "--environment 'lab'") {
		t.Fatalf("follow-up lost the reviewed archive: %s", next)
	}
	args := followupArgs(t, next)
	rc, out, diag = run(t, "", append(args, "--json")...)
	var r struct {
		Read   []struct{ Environment, Device, Source string } `json:"freshness"`
		Result struct {
			Flows []struct{ Status string } `json:"flows"`
		} `json:"result"`
	}
	if rc != cli.ExitOK || json.Unmarshal([]byte(out), &r) != nil || len(r.Read) != 1 || r.Read[0].Environment != "lab" || r.Read[0].Device != dev.ID || r.Read[0].Source != string(cache.SourceStored) || len(r.Result.Flows) != 1 || r.Result.Flows[0].Status != "allowed" {
		t.Fatalf("replayed offline referral: exit %d evidence %+v flows %+v diag %s", rc, r.Read, r.Result.Flows, diag)
	}
}

func checkEvidence(t *testing.T, args []string, want int, source cache.Source, failed bool) bool {
	t.Helper()
	code, out, diag := run(t, "", append(args, "--environment", "lab", "--json")...)
	command := args[0]
	if command == "hits" {
		command += "." + args[1]
	}
	var doc struct {
		Schema    string
		Result    json.RawMessage
		Freshness []struct {
			Skipped string
			Attempt json.RawMessage
			Receipt cache.Receipt
			Failure failure.Code
		}
	}
	if code != want || json.Unmarshal([]byte(out), &doc) != nil || len(doc.Freshness) != 1 || doc.Schema != expectedSchema(command) || doc.Freshness[0].Receipt.Source != source || (doc.Freshness[0].Failure != "") != failed || (string(doc.Result) == "null") != (want == cli.ExitError) {
		t.Fatalf("%v: code=%d stdout=%s stderr=%s", args, code, out, diag)
	}
	if source == cache.SourceFallback && doc.Freshness[0].Skipped == "" && len(doc.Freshness[0].Attempt) == 0 {
		t.Fatalf("fallback missing attempted refresh: %s", out)
	}
	return len(doc.Freshness[0].Attempt) > 0
}

func configureFailedRefresh(t *testing.T, dir string) {
	t.Helper()
	// Fail an actual SSH refresh before authentication. The old counter remains usable in auto only.
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	if err := os.WriteFile(filepath.Join(dir, "credentials.env"), []byte("NC_DEVICE_USERNAME=fixture\nNC_DEVICE_PASSWORD=fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	profileText := fmt.Sprintf("inventory: devices.yml\nenv_file: credentials.env\nruntime_ttl: 1ns\nssh: {port: %s, login_timeout: 1s}\n", port)
	if err := os.WriteFile(filepath.Join(dir, "lab.yml"), []byte(profileText), 0600); err != nil {
		t.Fatal(err)
	}
}
