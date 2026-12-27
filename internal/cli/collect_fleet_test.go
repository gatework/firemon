package cli_test

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/firemon/internal/cli"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/archive"
)

func TestCollectTopologyForcesLiveReadForEachMember(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	env := map[string]string{"HOME": home, "GATEWORK_CONFIG_HOME": home, "FIREMON_CONFIG": filepath.Join(home, "firemon.yml"), "EXPECT_RECORD": "off"}
	for name, content := range map[string]string{
		"firemon.yml": "topology: topology.yml\n",
		"swtele.yml":  "inventory: devices.yml\nhistory_days: 7\n",
		"devices.yml": `devices:
  - {id: a, name: fw-east, mgmt: 192.0.2.1, platform: hillstone}
  - {id: b, name: fw-west, mgmt: 192.0.2.2, platform: hillstone}
  - {id: unrelated, mgmt: 192.0.2.3, platform: hillstone}
  - {id: switch, mgmt: 192.0.2.4, platform: cisco_ios}
`,
		"topology.yml": "firewalls:\n  - {name: fw-east-192.0.2.1}\n  - {name: b}\n",
	} {
		if err := os.WriteFile(filepath.Join(home, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	profiles := filepath.Join(home, "environments")
	if err := os.Mkdir(profiles, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profiles, "lab.yml"), []byte("inventory: ../devices.yml\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(bootstrap.VersionedDir(filepath.Join(home, ".local", "share", "gatework")), "environments", "default", "cache", "configurations")
	body, err := os.ReadFile(hillstoneConf)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []device.Device{
		{ID: "a", Platform: "hillstone", Mgmt: netip.MustParseAddr("192.0.2.1")},
		{ID: "b", Platform: "hillstone", Mgmt: netip.MustParseAddr("192.0.2.2")},
	} {
		_, err := archive.Import(t.Context(), cacheDir, config.Backup{Device: store.DeviceKey(d, ""), Text: string(body), At: time.Date(2026, 11, 16, 10, 0, 0, 0, time.UTC), Source: "test"}, false)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ flags, want []string }{
		{nil, []string{"a", "b"}},
		{[]string{"--exclude", "id=b"}, []string{"a"}},
		{[]string{"--select", "id=b"}, []string{"b"}},
		{[]string{"--environment", "lab"}, []string{"a", "b", "unrelated"}},
		{[]string{"--environment", "lab", "--topology", filepath.Join(home, "topology.yml")}, []string{"a", "b"}},
	} {
		// A deliberately missing credential file prevents any SSH connection. Even a fresh
		// archive cannot satisfy collect, and one failure must not hide the next device.
		args := []string{"collect", "--json", "--env-file", filepath.Join(home, "missing.env")}
		code, out, diag := runEnv(t, env, "", append(args, tc.flags...)...)
		var report struct {
			Freshness []struct {
				Device string
				Source cache.Source
			}
		}
		if code != cli.ExitError || json.Unmarshal([]byte(out), &report) != nil {
			t.Fatalf("collect %v: %d %s %s", tc.flags, code, out, diag)
		}
		var got []string
		for _, r := range report.Freshness {
			if r.Source != cache.SourceUnavailable {
				t.Errorf("collect used %s for %s", r.Source, r.Device)
			}
			got = append(got, r.Device)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("collect %v: devices %v, want %v", tc.flags, got, tc.want)
		}
	}
	code, out, diag := runEnv(t, env, "", "search", "--offline", "--json", "--select", "id=a", "--src", "198.51.100.9", "--dst", "172.16.0.10", "--service", "tcp/443", "--no-design")
	var report struct {
		Freshness []struct {
			Device string
			Source cache.Source
		}
	}
	if code != cli.ExitOK || json.Unmarshal([]byte(out), &report) != nil || len(report.Freshness) != 1 || report.Freshness[0].Device != "a" || report.Freshness[0].Source != cache.SourceStored {
		t.Fatalf("search after collection: %d %s %s", code, out, diag)
	}
	code, _, diag = runEnv(t, env, "", "collect", "--select", "id=unrelated")
	if code != cli.ExitUsage || !strings.Contains(diag, "选择") {
		t.Errorf("out-of-scope member: %d %s", code, diag)
	}
	for _, entry := range []string{"{name: unknown}", "{name: a, host: 192.0.2.3}", "{name: switch}"} {
		if err := os.WriteFile(filepath.Join(home, "topology.yml"), []byte("firewalls:\n  - {name: b}\n  - "+entry+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		code, out, diag := runEnv(t, env, "", "collect")
		if code != cli.ExitUsage || out != "" || strings.Contains(diag, "正在联机") {
			t.Fatalf("invalid topology %s started collection: %d %s %s", entry, code, out, diag)
		}
	}
	// With an environment inventory, inline membership scopes collection as well as search.
	if err := os.WriteFile(env["FIREMON_CONFIG"], []byte("environment: lab\ntimezone: UTC\nfirewalls:\n  - {name: b}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, diag = runEnv(t, env, "", "collect", "--json", "--env-file", filepath.Join(home, "missing.env"))
	var roster struct{ Freshness []struct{ Device string } }
	if code != cli.ExitError || json.Unmarshal([]byte(out), &roster) != nil || len(roster.Freshness) != 1 || roster.Freshness[0].Device != "b" {
		t.Fatalf("inline roster: %d %s %s", code, out, diag)
	}

}
