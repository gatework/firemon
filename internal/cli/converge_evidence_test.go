package cli_test

import (
	"encoding/json"
	"errors"
	"fmt"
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
	args := []string{"converge", "plan", "--vendor", "paloalto", fixtureDeviceConfig, path, "--out", dir}
	type result struct {
		Plan           struct{ Verified bool }
		PreviousExport string `json:"previous_export"`
		Files          []string
	}
	for _, flags := range [][]string{nil, {"-v"}, {"-vv"}} {
		code, out, diag := run(t, "", append(args, flags...)...)
		if code != cli.ExitOK || !strings.Contains(out, "已验证全部判定不变") ||
			!strings.Contains(out, "\n\n  变更命令：\n\n    delete address-group spare") || !strings.Contains(out, "\n\n  回退命令：\n\n    set address web ip-netmask 192.0.2.1") ||
			!strings.Contains(out, "清理脚本 "+filepath.Join(dir, "fixture-cleanup.txt")) || !strings.Contains(out, "回退脚本 "+filepath.Join(dir, "fixture-rollback.txt")) {
			t.Fatalf("plan detail %v: exit %d, %s%s", flags, code, out, diag)
		}
	}
	var first, second []result
	code, out, diag := run(t, "", append(args, "--json")...)
	if err := json.Unmarshal(resultJSON(t, "converge.plan", out), &first); err != nil || code != cli.ExitOK || len(first) != 1 || !first[0].Plan.Verified || len(first[0].Files) != 2 {
		t.Fatalf("initial export: %d %q %v", code, diag, err)
	}
	selected := slices.Concat(args, []string{"--finding", "unused-object:address:web"})
	code, out, diag = run(t, "", append(selected, "--json")...)
	if err := json.Unmarshal(resultJSON(t, "converge.plan", out), &second); err != nil || code != cli.ExitUndecided || len(second) != 1 ||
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
		filepath.Base(inventory): "firewalls:\n  - {name: east, cluster: east}\n  - {name: west, cluster: west}\n",
		filepath.Base(counter):   `{"firewall":"east","taken":"2026-11-01T10:00:00Z","counters":[]}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env, id := importFirewallDir(t, dir, "--topology", inventory, "--timezone", "UTC")
	code, out, diag := runEnv(t, env, "", "converge", "--no-settings", "--environment", "lab", "--topology", inventory, "--snapshot", id, "--timezone", "UTC", "--hits", counter, "--min-window", "72h", "--json")
	var reports []struct {
		Cluster string
		Next    string `json:"next_command"`
	}
	if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "converge", out), &reports) != nil || len(reports) != 2 {
		t.Fatalf("review: %d %s%s", code, out, diag)
	}
	for _, r := range reports {
		followup := followupArgs(t, r.Next)
		for _, value := range []string{"audit", "--plan", "--no-settings", id, "UTC", counter, "72h0m0s", r.Cluster} {
			if !slices.Contains(followup, value) {
				t.Fatalf("missing %s in %v", value, followup)
			}
		}
		code, out, diag = runEnv(t, env, "", followup...)
		if code != cli.ExitOK || !strings.Contains(out, "评估 1 份配置") || !strings.Contains(out, "删除地址对象 "+r.Cluster+"-spare") ||
			!strings.Contains(out, "变更命令：\n\n    delete address "+r.Cluster+"-spare") || !strings.Contains(out, "回退命令：\n\n    set address "+r.Cluster+"-spare") {
			t.Fatalf("replay of %s: exit %d, stdout %s, stderr %s", r.Next, code, out, diag)
		}
	}
}

func TestConvergenceUsesEveryNamedHAMember(t *testing.T) {
	t.Parallel()
	store := t.TempDir()
	data := firewallFiles(t, "primary", paloaltoConf, "standby", paloaltoConf)
	raw, err := os.ReadFile(paloaltoConf)
	if err != nil {
		t.Fatal(err)
	}
	write := func(file, body string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(data, "primary-192.0.2.1.txt"), string(raw)+"\nset deviceconfig high-availability enabled yes\n")
	roster := filepath.Join(store, "roster.yml")
	write(roster, "firewalls:\n  - {name: primary, cluster: pair, role: active}\n  - {name: standby, cluster: pair, role: backup}\n")
	env, id := importFirewallDir(t, data, "--topology", roster)
	unpaired := importSnapshot(t, env, data)
	call := func(args ...string) (int, string, string) {
		t.Helper()
		return runEnv(t, env, "", append(args, "--hits-dir", store)...)
	}
	hitFile := func(name, date string) string {
		t.Helper()
		path := filepath.Join(store, name+".json")
		write(path, fmt.Sprintf(`{"firewall":"%s","taken":"%s","since":"2026-09-01T00:00:00Z","counters":[{"rule":"web-in","hits":0}]}`, name, date))
		return path
	}
	importHits := func(name, path string, bound bool) int {
		t.Helper()
		args := []string{"hits", "import", "--name", name, "--file", path}
		if bound {
			args = append(args, "--snapshot", id, "--select", name)
		}
		code, _, diag := call(args...)
		if code != 0 {
			t.Log(diag)
		}
		return code
	}
	type review struct {
		Missing    []string `json:"missing_hit_members"`
		Incomplete bool     `json:"hit_roster_incomplete"`
		Findings   []struct{ ID string }
	}
	check := func(missing []string, incomplete, zero bool, opts ...string) {
		t.Helper()
		snapshotID := id
		if !slices.Contains(opts, "--topology") {
			snapshotID = unpaired
		}
		args := append([]string{"converge", "--snapshot", snapshotID, "--json"}, opts...)
		code, out, diag := call(args...)
		var rows []review
		if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "converge", out), &rows) != nil || len(rows) != 1 {
			t.Fatalf("%v: %d %s%s", opts, code, out, diag)
		}
		got := false
		for _, f := range rows[0].Findings {
			got = got || f.ID == converge.CategoryZeroHit.String()+":web-in"
		}
		if !slices.Equal(rows[0].Missing, missing) || rows[0].Incomplete != incomplete || zero != got {
			t.Fatalf("%v: missing %v, incomplete %t, zero %t; want %v %t %t", opts, rows[0].Missing, rows[0].Incomplete, got, missing, incomplete, zero)
		}
	}
	one := []string{"--select", "primary"}
	two := []string{"--select", "standby"}
	both := []string{"--topology", roster}
	left := hitFile("primary", "2026-11-16T10:00:00Z")
	right := hitFile("standby", "2026-11-16T10:00:00Z")
	if importHits("primary", left, true) != 0 {
		t.Fatal("primary counters")
	}
	check([]string{"standby"}, false, false, both...)
	if importHits("standby", right, true) != 0 {
		t.Fatal("standby counters")
	}
	check(nil, false, true, both...)
	for _, args := range [][]string{{"hits", "show"}, {"hits", "import", "--file", right, "--snapshot", id, "--select", "standby"}} {
		code, out, diag := call(append(args, "--name", "standby", "--json")...)
		if code != cli.ExitOK {
			t.Fatal(diag)
		}
		export := filepath.Join(store, "counter-export.json")
		write(export, out)
		check(nil, false, true, append(two, "--hits", export)...)
	}
	check(nil, true, false, one...)
	check(nil, false, true, two...)
	check(nil, true, false, append(one, "--hits", left)...)
	check(nil, true, false, append(two, "--topology", roster, "--hits", right)...)
	if code, out, diag := call("audit", "--plan", "--snapshot", id, "--select", "standby", "--topology", roster, "--json"); code != cli.ExitUndecided || !strings.Contains(out, "主设备配置") || strings.Contains(out, `"script":`) {
		t.Fatalf("cleanup with only a standby observation: %d %s%s", code, out, diag)
	}
	// A different destination under the same policy ID invalidates that member's old counts.
	replaced := strings.Replace(string(raw), "rules web-in destination public-web", "rules web-in destination web-01", 1)
	if replaced == string(raw) {
		t.Fatal("fixture policy did not change")
	}
	write(filepath.Join(data, "standby-192.0.2.2.txt"), replaced)
	first := id
	id = importSnapshot(t, env, data, "--topology", roster)
	unpaired = importSnapshot(t, env, data)
	if first == id {
		t.Fatal("configuration did not create a new snapshot")
	}
	check([]string{"standby"}, false, false, two...)
	if importHits("standby", right, true) == 0 {
		t.Fatal("old observation rebound to a new rule")
	}
	if importHits("standby", hitFile("standby", "2026-11-17T10:00:00Z"), true) != 0 {
		t.Fatal("fresh observation refused")
	}
	check(nil, false, true, two...)
	check(nil, false, false, both...)
	// Reset time alone cannot certify a zero. An independently dated sample can.
	csv := filepath.Join(store, "counts.csv")
	write(csv, "rule,hits,reset\nweb-in,0,2026-01-01T00:00:00Z\n")
	check(nil, false, false, append(two, "--hits", csv)...)
	write(csv, "rule,hits,reset,taken\nweb-in,0,2026-01-01T00:00:00Z,2026-03-01T00:00:00Z\n")
	check(nil, false, true, append(two, "--hits", csv)...)
	// Selectors naming the same address cannot create a second physical member.
	check(nil, true, false, "--select", "192.0.2.1", "--select", "::ffff:192.0.2.1", "--topology", roster)
	check(nil, false, false, "--select", "primary", "--select", "standby", "--topology", roster)
	// Counters imported without a configuration cannot acquire a baseline on reimport.
	env, id = importFirewallFiles(t, "unbound", paloaltoConf, "other", paloaltoConf)
	unpaired = id
	archive := hitFile("unbound", "2026-11-16T10:00:00Z")
	if importHits("unbound", archive, false) != 0 || importHits("unbound", archive, true) == 0 {
		t.Fatal("unbound observation acquired a baseline on reimport")
	}
	check([]string{"unbound"}, false, false, "--select", "unbound")
	check(nil, false, true, "--select", "unbound", "--hits", archive)
	code, _, _ := call("hits", "import", "--snapshot", id, "--select", "other", "--name", "other", "--file", archive)
	if code != cli.ExitUsage {
		t.Fatalf("archive bound to a different physical member: %d", code)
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
		{[]string{"hits", "import", "--name", "../edge", "--file", "counts.csv"}, "--name"},
		{[]string{"hits", "collect", "--name", "edge", "--host", "192.0.2.10"}, "--vendor"},
		{[]string{"hits", "collect", "--name", "edge", "--command", "show policy"}, "--command"},
		{[]string{"parse", "--host", "edge.example", "--vendor", "hillstone"}, "--host"},
		{[]string{"parse", "--host", "192.0.2.300", "--device-config", "edge.conf"}, "--host"},
		{[]string{"--vendor", "unknown", "parse", "--device-config", "edge.conf"}, "--vendor"},
		{[]string{"change", "--apply", strings.Repeat("a", 64), "--confirm", strings.Repeat("a", 64), "--port", "65536"}, "--port"},
		{[]string{"parse", "--host", "192.0.2.10", "--port=0"}, "--port"},
		{[]string{"hits", "collect", "--name", "edge", "--host", "192.0.2.10", "--vendor", "hillstone", "--command-timeout=-1s"}, "--command-timeout"},
		{[]string{"hits", "import", "--name", "edge"}, "--file"},
		{[]string{"hits", "show", "--file", "counts.csv"}, "--file"},
		{[]string{"converge", "--out", dir}, "audit --plan"},
		{[]string{"converge", "--hits="}, "--hits"},
		{[]string{"converge", "plan", "--finding="}, "--finding"},
		{[]string{"converge", "plan", "--min-window=-1s"}, "--min-window"},
	} {
		args := append(slices.Clone(tc.args), "--settings", missing)
		if args[0] == "hits" || args[0] == "converge" {
			args = append(args, "--hits-dir", store)
		}
		code, out, diag := run(t, "", args...)
		if code != cli.ExitUsage || out != "" || !strings.Contains(diag, tc.want) || strings.Contains(diag, missing) {
			t.Errorf("%v: exit %d, stdout %q, diagnostic %q", tc.args, code, out, diag)
		}
	}
	code, out, diag := runEnv(t, map[string]string{"HOME": dir}, "", "collect", "--no-settings")
	if code != cli.ExitUsage || out != "" || !strings.Contains(diag, "环境") {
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
		code, out, diag := run(t, "", append(args, "--name", "edge", "--hits-dir", store)...)
		if code != cli.ExitOK || !strings.Contains(out, "3 条策略，有命中 1 条，计数为零 1 条，计数不确定 1 条") ||
			!strings.Contains(out, "设备采集时间 2026-10-01T00:00:00Z") || strings.Contains(out, "2026-07-01") {
			t.Fatalf("%v: exit %d, %s%s", args, code, out, diag)
		}
		code, out, diag = run(t, "", append(args, "--name", "edge", "--hits-dir", store, "--json")...)
		var doc struct {
			Freshness []struct {
				Source     string
				RecordedAt string `json:"recorded_at"`
			}
		}
		var counts struct {
			Firewall, Taken string
			Counters        []struct {
				Rule  string
				Hits  uint64
				Reset string
			}
		}
		wantSource := "file"
		if args[1] == "show" {
			wantSource = "stored"
		}
		if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "hits."+args[1], out), &counts) != nil ||
			json.Unmarshal([]byte(out), &doc) != nil || counts.Firewall != "edge" || counts.Taken != "2026-10-01T00:00:00Z" ||
			len(doc.Freshness) != 1 || doc.Freshness[0].Source != wantSource || doc.Freshness[0].RecordedAt != counts.Taken {
			t.Fatalf("%v lost the observation identity or time: %d %s%s", args, code, out, diag)
		}
		export := filepath.Join(t.TempDir(), "hits.json")
		if err := os.WriteFile(export, []byte(out), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, _, diag := run(t, "", "hits", "import", "--name", "edge", "--hits-dir", store, "--file", export); code != cli.ExitOK {
			t.Fatalf("re-import %v: %d %s", args, code, diag)
		}
		wantRules := []string{"used", "used", "zero", "ambiguous", "ambiguous"}
		wantHits := []uint64{2, 3, 0, 0, 0}
		if len(counts.Counters) != len(wantRules) {
			t.Fatalf("raw counter rows: %v", counts.Counters)
		}
		for i, row := range counts.Counters {
			if row.Rule != wantRules[i] || row.Hits != wantHits[i] || (row.Reset == "2026-07-01T00:00:00Z") != (i == 2) {
				t.Errorf("raw counter row %d: %+v", i, row)
			}
		}
	}
	code, out, diag := run(t, "", "hits", "show", "--name", "edge", "--hits-dir", store, "-v")
	if code != cli.ExitOK || !strings.Contains(out, "计数复位") || !strings.Contains(out, "2026-07-01T00:00:00Z") {
		t.Fatalf("counter detail: exit %d, %s%s", code, out, diag)
	}
	for _, want := range []string{"used 3 2", "ambiguous 不确定 2"} {
		if !strings.Contains(strings.Join(strings.Fields(out), " "), want) {
			t.Errorf("counter evidence missing %q: %s", want, out)
		}
	}
}
