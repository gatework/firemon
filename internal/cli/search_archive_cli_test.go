package cli_test

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/backup"

	"github.com/gatework/firemon/internal/cli"
)

func TestSearchLocalArchiveIsScopedAndOffline(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	env := map[string]string{"HOME": home, "FIREMON_TOPOLOGY": filepath.Join(home, "topology.yml")}
	if err := os.WriteFile(env["FIREMON_TOPOLOGY"], []byte("firewalls:\n  - name: lab-pa1\n    host: 192.0.2.1\n    protected:\n      - zone: trust\n        networks: [10.0.0.0/16]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runSearch := func(extra ...string) (int, string, string) {
		return runEnv(t, env, "", append([]string{"search", "--src", "10.0.5.1", "--dst", "203.0.113.208", "--service", "udp/53", "--no-design"}, extra...)...)
	}
	if code, _, msg := runSearch(); code != cli.ExitUsage || !strings.Contains(msg, "firemon collect") {
		t.Fatalf("empty archive: %d %s", code, msg)
	}
	body := publishedSearchBackup(t, filepath.Join(bootstrap.VersionedDir(filepath.Join(home, ".local", "share", "gatework")), "environments", "default", "tools", "netops", "runs"))
	for _, flags := range [][]string{nil, {"--offline", "--select", "id=lab-pa1"}, {"--exclude", "id=other"}} {
		code, out, diag := runSearch(append(flags, "-v")...)
		if code != cli.ExitFindings || !strings.Contains(out, "lab-pa1") {
			t.Fatalf("%v: %d %s%s", flags, code, out, diag)
		}
	}
	for _, tc := range []struct {
		flags   []string
		message string
	}{
		{[]string{"--exclude", "id=lab-pa1"}, ""},
		{[]string{"--select", "id=other"}, ""},
		{[]string{"--select", "not-a-field=x"}, "not-a-field"},
		{[]string{"--live"}, "--live"},
		{[]string{"--resolve"}, "--resolve"},
		{[]string{"--no-settings"}, "firemon collect"},
		{[]string{"--environment", "missing", "--offline"}, "missing"},
		{[]string{"--snapshot", strings.Repeat("a", 64)}, "环境"},
		{[]string{"--host", "192.0.2.100", "--offline"}, "--offline"},
		{[]string{"--device-config", filepath.Join(home, "missing.conf")}, "missing.conf"},
	} {
		code, _, diag := runSearch(tc.flags...)
		if code != cli.ExitUsage || diag == "" || !strings.Contains(diag, tc.message) {
			t.Errorf("%v unexpectedly used archive: %d %s", tc.flags, code, diag)
		}
		if (slices.Contains(tc.flags, "--select") || slices.Contains(tc.flags, "--exclude")) &&
			(strings.Contains(diag, "需要设备环境或固定快照") || strings.Contains(diag, "缺少防火墙配置")) {
			t.Errorf("archive selector bypassed: %s", diag)
		}
	}
	for _, flags := range [][]string{nil, {"--offline", "--select", "id=lab-pa1"}} {
		args := append([]string{"nat", "--ip", "172.16.0.10"}, flags...)
		code, out, msg := runEnv(t, env, "", args...)
		if code != cli.ExitOK || !strings.Contains(out, "198.51.100.80") || !strings.Contains(out, "172.16.0.10") || !strings.Contains(msg, "本地 NetOps 备份") {
			t.Errorf("NAT from configured backup: %d %s%s", code, out, msg)
		}
	}
	if err := os.WriteFile(body, []byte("different configuration"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, diag := runSearch(); code != cli.ExitError || out != "" || diag == "" {
		t.Fatalf("altered backup supplied a policy decision: %d %s %s", code, out, diag)
	}
}

func publishedSearchBackup(t *testing.T, runs string) string {
	t.Helper()
	at := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	batch, err := store.NewCollectionBatch(runs, at)
	if err != nil {
		t.Fatal(err)
	}
	d := device.Device{ID: "lab-pa1", Name: "lab-pa1", Platform: "palo_alto", Mgmt: netip.MustParseAddr("192.0.2.1")}
	body, err := os.ReadFile(paloaltoConf)
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.Begin(t.Context(), batch.Store, []device.Device{d}); err != nil {
		t.Fatal(err)
	}
	r, err := backup.Save(t.Context(), batch.Store, d, body, at, cache.SourceCollected)
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.Finish(t.Context(), batch.Store, []backup.FileReceipt{r}); err != nil {
		t.Fatal(err)
	}
	if _, err := batch.Publish(t.Context()); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(batch.Root(), r.File)
}
