package cli_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/firemon/converge"
	"github.com/gatework/firemon/internal/cli"
)

func TestConvergeReviewWithdrawsUnverifiedCleanup(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "pa.conf")
	if err := os.WriteFile(path, []byte("set address web ip-netmask 192.0.2.1\nset address-group spare static [ web ]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"converge", "plan", "--vendor", "paloalto", "--config", path, "--out", dir}
	type result struct {
		Plan           struct{ Verified bool }
		PreviousExport string `json:"previous_export"`
		Files          []string
	}
	for _, flags := range [][]string{nil, {"-v"}, {"-vv"}} {
		code, out, diag := run(t, "", append(args, flags...)...)
		if code != cli.ExitOK || !strings.Contains(out, "已验证全部判定不变") ||
			!strings.Contains(out, "\n\n  变更命令：\ndelete address-group spare") || !strings.Contains(out, "\n\n  回退命令：\nset address web ip-netmask 192.0.2.1") ||
			!strings.Contains(out, "清理脚本 "+filepath.Join(dir, "firewall-cleanup.txt")) || !strings.Contains(out, "回退脚本 "+filepath.Join(dir, "firewall-rollback.txt")) {
			t.Fatalf("plan detail %v: exit %d, %s%s", flags, code, out, diag)
		}
	}
	var first, second []result
	code, out, diag := run(t, "", append(args, "--json")...)
	if err := json.Unmarshal([]byte(out), &first); err != nil || code != cli.ExitOK || len(first) != 1 || !first[0].Plan.Verified || len(first[0].Files) != 2 {
		t.Fatalf("initial export: %d %q %v", code, diag, err)
	}
	selected := slices.Concat(args, []string{"--select", "unused-object:address:web"})
	code, out, diag = run(t, "", append(selected, "--json")...)
	if err := json.Unmarshal([]byte(out), &second); err != nil || code != cli.ExitUndecided || len(second) != 1 ||
		second[0].Plan.Verified || len(second[0].Files) != 0 || second[0].PreviousExport == "" || !strings.Contains(out, "still in use") {
		t.Fatalf("unverified cleanup: %d %q %s %v", code, diag, out, err)
	}
	for _, file := range first[0].Files {
		if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("old current script %s: %v", file, err)
		}
		if _, err := os.Stat(filepath.Join(second[0].PreviousExport, filepath.Base(file))); err != nil {
			t.Fatal(err)
		}
	}
	if code, out, _ := run(t, "", selected...); code != cli.ExitUndecided || !strings.Contains(out, "验证未通过") {
		t.Fatalf("text review: %d %s", code, out)
	}
	if code, _, diag := run(t, "", args...); code != cli.ExitOK {
		t.Fatal(diag)
	}
	if err := os.WriteFile(path, []byte("set vsys vsys2 address web ip-netmask 192.0.2.1\nset vsys vsys2 address-group spare static [ web ]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, diag = run(t, "", append(args, "--plan-out", t.TempDir())...)
	if code != cli.ExitUndecided || !strings.Contains(out, "清理方案需复核") || !strings.Contains(out, "虚拟系统") || strings.Contains(out, "变更命令：") || !strings.Contains(out, "上次导出的清理和回退文件已移至") {
		t.Fatalf("foreign namespace: exit %d, %s%s", code, out, diag)
	}
	for _, file := range first[0].Files {
		if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("previous namespace scripts still current: %v", err)
		}
	}
}

func TestConvergencePlanFollowup(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	inventory := filepath.Join(dir, "member's roster.yml")
	counter := filepath.Join(dir, "hit counts.json")
	for name, body := range map[string]string{
		"east-192.0.2.1.txt":     "set address east-spare ip-netmask 192.0.2.1\n",
		"west-192.0.2.2.txt":     "set address west-spare ip-netmask 192.0.2.2\n",
		filepath.Base(inventory): "firewalls:\n  - {name: east-192.0.2.1, cluster: east}\n  - {name: west-192.0.2.2, cluster: west}\n",
		filepath.Base(counter):   `{"firewall":"east-192.0.2.1","taken":"2026-11-01T10:00:00Z","counters":[]}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, out, diag := run(t, "", "converge", "--no-settings", "--inventory", inventory, "--backup-dir", dir, "--timezone", "UTC", "--hits", counter, "--min-window", "72h", "--json")
	var reports []struct {
		Cluster string
		Next    string `json:"next_command"`
	}
	if code != cli.ExitOK || json.Unmarshal([]byte(out), &reports) != nil || len(reports) != 2 {
		t.Fatalf("review: %d %s%s", code, out, diag)
	}
	for _, r := range reports {
		followup := healthFollowupArgs(t, r.Next)
		for _, value := range []string{"converge", "plan", "--no-settings", inventory, dir, "UTC", counter, "72h0m0s", r.Cluster} {
			if !slices.Contains(followup, value) {
				t.Fatalf("missing %s in %v", value, followup)
			}
		}
		code, out, diag = run(t, "", followup...)
		if code != cli.ExitOK || !strings.Contains(out, "评估 1 份配置") || !strings.Contains(out, "删除地址对象 "+r.Cluster+"-spare") ||
			!strings.Contains(out, "变更命令：\ndelete address "+r.Cluster+"-spare") || !strings.Contains(out, "回退命令：\nset address "+r.Cluster+"-spare") {
			t.Fatalf("replay of %s: exit %d, stdout %s, stderr %s", r.Next, code, out, diag)
		}
	}
}

func TestConvergenceUsesEveryNamedHAMember(t *testing.T) {
	t.Parallel()
	store := t.TempDir()
	inventory := filepath.Join(store, "inventory.yml")
	pair := []byte("firewalls:\n  - name: primary\n    cluster: pair\n    snapshot: snapshot-a\n  - name: standby\n    cluster: pair\n    snapshot: snapshot-b\n")
	if err := os.WriteFile(inventory, pair, 0o600); err != nil {
		t.Fatal(err)
	}
	call := func(args ...string) string {
		t.Helper()
		code, out, errOut := run(t, "", append(args, "--snapshot-store", store)...)
		if code != cli.ExitOK {
			t.Fatalf("exit %d: %s", code, errOut)
		}
		return out
	}
	raw, err := os.ReadFile(paloaltoConf)
	if err != nil {
		t.Fatal(err)
	}
	haConfig := filepath.Join(store, "ha.conf")
	if err := os.WriteFile(haConfig, append(raw, "\nset deviceconfig high-availability enabled yes\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	call("snapshot", "import", "--config", haConfig, "--vendor", "paloalto", "--name", "snapshot-a")
	call("snapshot", "import", "--config", paloaltoConf, "--vendor", "paloalto", "--name", "snapshot-b")
	importHits := func(name string) {
		t.Helper()
		path := filepath.Join(store, name+".json")
		content := `{"firewall":"` + name + `","taken":"2026-11-16T10:00:00Z","since":"2026-09-01T00:00:00Z","counters":[{"rule":"web-in","hits":0}]}`
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		call("hits", "import", "--name", name, "--file", path)
	}
	type review struct {
		Missing    []string `json:"missing_hit_members"`
		Incomplete bool     `json:"hit_roster_incomplete"`
		Findings   []struct {
			ID string `json:"id"`
		} `json:"findings"`
	}
	check := func(missing []string, incomplete, wantZero bool, source ...string) {
		t.Helper()
		var results []review
		if err := json.Unmarshal([]byte(call(append([]string{"converge", "--json"}, source...)...)), &results); err != nil || len(results) != 1 {
			t.Fatalf("reading cluster review: %v", err)
		}
		found := false
		for _, f := range results[0].Findings {
			found = found || f.ID == converge.CategoryZeroHit.String()+":web-in"
		}
		if !slices.Equal(results[0].Missing, missing) || results[0].Incomplete != incomplete || found != wantZero {
			t.Fatalf("%v: missing %v, incomplete roster %v, zero-hit finding %v", source, results[0].Missing, results[0].Incomplete, found)
		}
	}
	importHits("snapshot-a")
	check([]string{"standby"}, false, false, "--inventory", inventory)
	importHits("snapshot-b")
	check(nil, false, true, "--inventory", inventory)
	check(nil, true, false, "--snapshot-name", "snapshot-a")
	check(nil, false, true, "--snapshot-name", "snapshot-b")
	if err := os.WriteFile(inventory, []byte("firewalls:\n  - name: standby\n    role: backup\n    snapshot: snapshot-b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check(nil, true, false, "--inventory", inventory)
	importHits("lab-pa1")
	check(nil, true, false, "--config", haConfig, "--hits", filepath.Join(store, "lab-pa1.json"))
	const backup = "standby-192.0.2.11"
	if err := os.WriteFile(filepath.Join(store, backup+".txt"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inventory, []byte("firewalls:\n  - name: "+backup+"\n    role: backup\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	importHits(backup)
	check(nil, true, false, "--backup-dir", store, "--inventory", inventory, "--hits", filepath.Join(store, backup+".json"))

	// The same rule name now permits a different destination.
	replaced := strings.Replace(string(raw), "rules web-in destination public-web", "rules web-in destination web-01", 1)
	revised := filepath.Join(store, "revised.conf")
	if err := os.WriteFile(revised, []byte(replaced), 0o600); err != nil {
		t.Fatal(err)
	}
	call("snapshot", "import", "--config", revised, "--vendor", "paloalto", "--name", "snapshot-b")
	check([]string{"snapshot-b"}, false, false, "--snapshot-name", "snapshot-b")
	old := filepath.Join(store, "snapshot-b.json")
	if code, _, _ := run(t, "", "hits", "import", "--snapshot-store", store, "--name", "snapshot-b", "--file", old); code == cli.ExitOK {
		t.Fatal("reimport rebound the same observation to a different configuration")
	}
	fresh := `{"firewall":"snapshot-b","taken":"2026-11-17T10:00:00Z","since":"2026-09-01T00:00:00Z","counters":[{"rule":"web-in","hits":0}]}`
	if err := os.WriteFile(old, []byte(fresh), 0o600); err != nil {
		t.Fatal(err)
	}
	call("hits", "import", "--name", "snapshot-b", "--file", old)
	check(nil, false, true, "--snapshot-name", "snapshot-b")
	if err := os.WriteFile(inventory, pair, 0o600); err != nil {
		t.Fatal(err)
	}
	// The standby observed its own replacement policy. Its count cannot
	// complete the primary's observation of the old policy under this ID.
	check(nil, false, false, "--inventory", inventory)

	// A reset timestamp does not say when an archived CSV was collected.
	csv := filepath.Join(store, "counters.csv")
	if err := os.WriteFile(csv, []byte("rule,hits,reset\nweb-in,0,2026-01-01T00:00:00Z\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check(nil, false, false, "--config", paloaltoConf, "--hits", csv)
	if err := os.WriteFile(csv, []byte("rule,hits,reset,taken\nweb-in,0,2026-01-01T00:00:00Z,2026-03-01T00:00:00Z\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check(nil, false, true, "--config", paloaltoConf, "--hits", csv)

	// Aliases of a single physical device cannot attest to its HA peer.
	// A second, independently addressed member completes the roster.
	for name, host := range map[string]string{"alias-a": "192.0.2.11", "alias-b": "::ffff:192.0.2.11", "peer": "192.0.2.12"} {
		call("snapshot", "import", "--config", paloaltoConf, "--name", name, "--host", host)
		importHits(name)
	}
	roster := "firewalls:\n  - name: alias-a\n    cluster: pair\n  - name: alias-b\n    cluster: pair\n"
	if err := os.WriteFile(inventory, []byte(roster), 0o600); err != nil {
		t.Fatal(err)
	}
	check(nil, true, false, "--inventory", inventory)
	check(nil, false, true, "--snapshot-name", "alias-a")
	sameSnapshot := "firewalls:\n  - name: one\n    cluster: pair\n    snapshot: alias-a\n  - name: two\n    cluster: pair\n    snapshot: alias-a\n"
	if err := os.WriteFile(inventory, []byte(sameSnapshot), 0o600); err != nil {
		t.Fatal(err)
	}
	check(nil, true, false, "--inventory", inventory)
	if err := os.WriteFile(inventory, []byte(roster+"  - name: peer\n    cluster: pair\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check(nil, false, true, "--inventory", inventory)

	// A legacy export archived before the configuration was available
	// needs an explicit association when subsequently reviewed.
	importHits("unbound-archive")
	call("snapshot", "import", "--config", paloaltoConf, "--name", "unbound-archive")
	archive := filepath.Join(store, "unbound-archive.json")
	if code, _, _ := run(t, "", "hits", "import", "--snapshot-store", store, "--name", "unbound-archive", "--file", archive); code == cli.ExitOK {
		t.Fatal("reimport claimed a later baseline for an existing unversioned observation")
	}
	check([]string{"unbound-archive"}, false, false, "--snapshot-name", "unbound-archive")
	check(nil, false, true, "--snapshot-name", "unbound-archive", "--hits", archive)

	// Selecting a cluster cannot resolve an archive label shared between
	// distinct devices across the inventory.
	call("snapshot", "import", "--config", paloaltoConf, "--name", "shared")
	importHits("shared")
	shared := "firewalls:\n  - name: edge-a\n    host: 192.0.2.13\n    snapshot: shared\n  - name: edge-b\n    host: 192.0.2.14\n    snapshot: shared\n"
	if err := os.WriteFile(inventory, []byte(shared), 0o600); err != nil {
		t.Fatal(err)
	}
	check([]string{"edge-a"}, false, false, "--inventory", inventory, "--cluster", "edge-a")
	if code, _, _ := run(t, "", "converge", "--snapshot-store", store, "--inventory", inventory, "--cluster", "edge-b", "--hits", filepath.Join(store, "shared.json")); code != cli.ExitUsage {
		t.Fatalf("shared archive label became unique after filtering: exit %d", code)
	}
}

func TestArchiveAndReviewModeValidation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing-settings")
	store := filepath.Join(dir, "new-store")
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"collect", "--config", "offline.conf"}, "--config"},
		{[]string{"snapshot", "list", "--config", "offline.conf"}, "--config"},
		{[]string{"snapshot", "import", "--name", "../edge", "--config", "offline.conf"}, "--name"},
		{[]string{"hits", "collect", "--name", "edge", "--host", "192.0.2.10"}, "--vendor"},
		{[]string{"hits", "collect", "--name", "edge", "--command", "show policy"}, "--command"},
		{[]string{"--host", "edge.example", "collect", "--vendor", "hillstone", "--name", "edge"}, "--host"},
		{[]string{"snapshot", "import", "--host", "192.0.2.300", "--config", "edge.conf", "--name", "edge"}, "--host"},
		{[]string{"--vendor", "unknown", "parse", "--config", "edge.conf"}, "--vendor"},
		{[]string{"deploy", "--port", "65536", "--plan-file", "missing.json"}, "--port"},
		{[]string{"converge", "plan", "--host", "192.0.2.10", "--port=0"}, "--port"},
		{[]string{"hits", "collect", "--name", "edge", "--host", "192.0.2.10", "--vendor", "hillstone", "--command-timeout=-1s"}, "--command-timeout"},
		{[]string{"hits", "import", "--name", "edge"}, "--file"},
		{[]string{"hits", "show", "--file", "counts.csv"}, "--file"},
		{[]string{"converge", "--out", dir}, "converge plan"},
		{[]string{"converge", "--hits="}, "--hits"},
		{[]string{"converge", "plan", "--select="}, "--select"},
		{[]string{"converge", "plan", "--min-window=-1s"}, "--min-window"},
	} {
		code, out, diag := run(t, "", append(tc.args, "--settings", missing, "--snapshot-store", store)...)
		if code != cli.ExitUsage || out != "" || !strings.Contains(diag, tc.want) || strings.Contains(diag, missing) {
			t.Errorf("%v: exit %d, stdout %q, diagnostic %q", tc.args, code, out, diag)
		}
	}
	code, out, diag := run(t, "", "collect", "--name", "edge", "--no-settings", "--snapshot-store", store)
	if code != cli.ExitUsage || out != "" || !strings.Contains(diag, "--host") {
		t.Errorf("collect without a device or environment: exit %d, stdout %q, diagnostic %q", code, out, diag)
	}
	if _, err := os.Stat(store); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid mode touched the archive: %v", err)
	}
}

func TestHitsShowCounterEvidence(t *testing.T) {
	t.Parallel()
	store := t.TempDir()
	file := filepath.Join(store, "counts.csv")
	const csv = "rule,hits,reset,taken\nused,2,,2026-10-01T00:00:00Z\nused,3,,2026-10-01T00:00:00Z\nzero,0,2026-07-01T00:00:00Z,2026-10-01T00:00:00Z\nambiguous,0,,2026-10-01T00:00:00Z\nambiguous,0,,2026-10-01T00:00:00Z\n"
	if err := os.WriteFile(file, []byte(csv), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"hits", "import", "--file", file}, {"hits", "show"}} {
		code, out, diag := run(t, "", append(args, "--name", "edge", "--snapshot-store", store)...)
		if code != cli.ExitOK || !strings.Contains(out, "3 条策略，有命中 1 条，计数为零 1 条，计数不确定 1 条") ||
			!strings.Contains(out, "设备采集时间 2026-10-01T00:00:00Z") || strings.Contains(out, "2026-07-01") {
			t.Fatalf("%v: exit %d, %s%s", args, code, out, diag)
		}
	}
	code, out, diag := run(t, "", "hits", "show", "--name", "edge", "--snapshot-store", store, "-v")
	if code != cli.ExitOK || !strings.Contains(out, "计数复位") || !strings.Contains(out, "2026-07-01T00:00:00Z") {
		t.Fatalf("counter detail: exit %d, %s%s", code, out, diag)
	}
}
