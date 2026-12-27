package cli_test

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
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
	"github.com/gatework/netops/v2/store/archive"
	"github.com/gatework/netops/v2/store/backup"
)

// Record the collector's observation time, independently of the backup mtime.
func recordedBackup(t *testing.T, env map[string]string, d device.Device, body []byte, at time.Time, flags ...string) string {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.Begin(t.Context(), st, []device.Device{d}); err != nil {
		t.Fatal(err)
	}
	row, err := backup.Save(t.Context(), st, d, body, at, cache.SourceCollected)
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.Finish(t.Context(), st, []backup.FileReceipt{row}); err != nil {
		t.Fatal(err)
	}
	return importSnapshot(t, env, st.Root(), flags...)
}

func TestOrderVerifyUsesOnlyLocalMemberEvidence(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	body, err := os.ReadFile(hillstoneConf)
	if err != nil {
		t.Fatal(err)
	}
	legacy := firewallFiles(t, "edge", hillstoneConf)
	if err := os.Chtimes(filepath.Join(legacy, "edge-192.0.2.1.txt"), at.Add(-time.Hour), at.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	env := firewallEnvironment(t, legacy)
	env["GATEWORK_DATA_HOME"] = t.TempDir()
	env["GATEWORK_CONFIG_HOME"] = filepath.Join(t.TempDir(), "configuration")
	if err := os.Rename(filepath.Join(env["HOME"], ".gatework"), env["GATEWORK_CONFIG_HOME"]); err != nil {
		t.Fatal(err)
	}
	d := device.Device{ID: "edge", Name: "edge", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "hillstone"}
	dir := t.TempDir()
	book := filepath.Join(dir, "services.json")
	if err := os.WriteFile(book, []byte(`{"order-web":["tcp/443"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	before := recordedBackup(t, env, d, body, at.Add(-time.Hour), "--timezone", "Asia/Tokyo", "--predefined-service", book)
	code, out, diag := runEnv(t, env, "", "search", "--snapshot", before, "--select", "edge",
		"--src", "198.51.100.9", "--dst", "172.16.0.10", "--service", "order-web", "--timezone", "Asia/Tokyo", "--predefined-service", book, "--plan-out", dir, "--json")
	var result struct {
		WorkOrder string `json:"work_order"`
	}
	if code != 0 || json.Unmarshal(resultJSON(t, "search", out), &result) != nil || filepath.Dir(result.WorkOrder) != dir {
		t.Fatalf("export: %d, %s%s", code, out, diag)
	}
	if err := os.Remove(book); err != nil {
		t.Fatal(err)
	}
	env["FIREMON_TIMEZONE"] = "UTC" // Replay uses the reviewed parser settings.
	journal := filepath.Join(bootstrap.VersionedDir(env["GATEWORK_DATA_HOME"]), "environments", "lab", "tools", "firemon", "deploy")
	verify := func(want int, detail string, extra ...string) {
		t.Helper()
		args := append([]string{"order", "verify", result.WorkOrder, "--json", "--env-file", filepath.Join(dir, "absent.env")}, extra...)
		code, out, diag := runEnv(t, env, "", args...)
		var report struct {
			Verified bool
			Members  []struct{ Verified bool }
			Tickets  []struct{ Verified bool }
		}
		if code != want || json.Unmarshal(resultJSON(t, "order.verify", out), &report) != nil || report.Verified != (want == 0) ||
			len(report.Members) != 1 || len(report.Tickets) != 1 || report.Tickets[0].Verified != (want == 0) || !strings.Contains(out, detail) {
			t.Fatalf("verify %v: %d, %s%s", extra, code, out, diag)
		}
		if _, err := os.Stat(journal); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("verification created a journal: %v", err)
		}
	}
	verify(4, "设备观测", "--snapshot", before)
	verify(4, "配置缺少设备观测时间", "--snapshot", importSnapshot(t, env, legacy))
	after := recordedBackup(t, env, d, body, at)
	verify(0, "policy_verdict", "--snapshot", after)
	if code, _, _ := runEnv(t, env, "", "order", "verify", result.WorkOrder, "--snapshot", after, "--predefined-service", book); code != 2 {
		t.Fatalf("missing explicit service book: exit %d", code)
	}
	if err := os.WriteFile(book, []byte(`{"order-web":["tcp/443"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	verify(0, "policy_verdict", "--snapshot", after, "--predefined-service", book, "--timezone", "Asia/Tokyo")
	private := t.TempDir()
	pending, err := store.Open(bootstrap.VersionedDir(private))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pending.WriteJSON(t.Context(), "pending/"+store.Name(d.Mgmt.String()), "original-physical-attempt"); err != nil {
		t.Fatal(err)
	}
	verify(4, "original-physical-attempt", "--snapshot", after, "--journal", private)
	verify(4, "采集回执") // An import alone did not collect from the active device.
	arc, err := archive.Open(filepath.Join(bootstrap.VersionedDir(env["GATEWORK_DATA_HOME"]), "environments", "lab", "cache", "configurations"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = arc.ObserveSession(t.Context(), d, "", cache.ModeLive, time.Hour, func(context.Context) (archive.ReadResult, error) {
		return archive.ReadResult{Text: string(body), ObservedAt: at}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	verify(0, "policy_verdict")
	_, err = arc.Observe(t.Context(), d, "", cache.ModeLive, time.Hour, func(context.Context) (string, error) {
		return "", errors.New("fixture collection failed")
	})
	if err == nil {
		t.Fatal("expected collector failure")
	}
	verify(4, "采集回执")
	verify(0, "policy_verdict", "--snapshot", after)

	// The previous order can still be checked after the current settings move.
	env2 := maps.Clone(env)
	env2["GATEWORK_ENVIRONMENT"] = "other"
	profiles := filepath.Join(env["GATEWORK_CONFIG_HOME"], "environments")
	if err := os.WriteFile(filepath.Join(profiles, "other.yml"), []byte("inventory: lab-devices.yml\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runEnv(t, env2, "", "order", "verify", result.WorkOrder); code != 2 {
		t.Fatalf("wrong environment: %d", code)
	}
	// A counter source belongs to the active environment. An unsuccessful read
	// in another environment must leave the whole tool directory absent.
	hitInput := filepath.Join(dir, "counters.json")
	if err := os.WriteFile(hitInput, []byte(`{"firewall":"edge","taken":"2026-11-17T10:00:00Z","counters":[{"rule":"web-in","hits":7}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if code, _, diag := runEnv(t, env, "", "hits", "import", "--file", hitInput, "--name", "edge"); code != 0 {
		t.Fatal(code, diag)
	}
	if code, out, diag := runEnv(t, env, "", "hits", "show", "--name", "edge", "--json"); code != 0 || !strings.Contains(out, "web-in") {
		t.Fatal(code, diag)
	}
	if code, _, _ := runEnv(t, env2, "", "hits", "show", "--name", "edge"); code != 1 {
		t.Fatalf("other environment hit evidence: %d", code)
	}
	if _, err := os.Stat(filepath.Join(bootstrap.VersionedDir(env["GATEWORK_DATA_HOME"]), "environments", "other", "tools")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read created tool directory: %v", err)
	}

}

func TestDomainHelpPaths(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"verify", "--order", "old.order"}, {"verify", "--help"}, {"deploy", "--help"}, {"order", "unknown", "--help"}, {"change", "unknown"}, {"help", "change", "unknown"}} {
		if code, out, diag := run(t, "", args...); code != 2 || out != "" || diag == "" {
			t.Fatalf("%v: %d, %q, %q", args, code, out, diag)
		}
	}
	for _, topic := range [][]string{{"block"}, {"change"}, {"converge", "plan"}, {"order", "verify"}} {
		code, out, diag := run(t, "", append(slices.Clone(topic), "--help")...)
		other, named, _ := run(t, "", append([]string{"help"}, topic...)...)
		if code != 0 || other != 0 || out != named || strings.Contains(out, "firemon deploy") || diag != "" {
			t.Fatalf("help %v: %d / %d: %s", topic, code, other, diag)
		}
	}
}
