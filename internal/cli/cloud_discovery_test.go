package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSearchDiscoversCloudFromProtectedAssets(t *testing.T) {
	env := map[string]string{"GATEWORK_DATA_HOME": t.TempDir(), "HOME": t.TempDir()}
	top := filepath.Join(t.TempDir(), "topology.yaml")
	cloud := `cloud_targets:
  - id: lab-internet-in
    account_id: '1234567890000000'
    region: cn-hangzhou
    boundary: internet
    direction: in
    ip_version: '4'
`
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(top, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(want int, marker string, args ...string) {
		t.Helper()
		code, out, diag := runEnv(t, env, "", append(args, "--topology", top)...)
		if code != want || !strings.Contains(out+diag, marker) {
			t.Fatalf("%v: exit %d want %d %q: %s%s", args, code, want, marker, out, diag)
		}
	}
	write(cloud)
	query := []string{"search", "--offline", "--src", "192.0.2.45", "--dst", "203.0.113.80", "--service", "443", "--no-design"}
	run(4, "观测不可用", query...)
	run(0, "云观测", "cache", "import", "../../testdata/cloudfw/internet-in.json", "--cloud-target", "lab-internet-in")
	run(3, "lab-deny-office", query...)
	run(4, "设备出口 → 云互联网入站", "search", "--device-config", hillstoneConf, "--src", "10.0.0.4", "--dst", "203.0.113.80", "--service", "443", "--no-design")
	run(4, "部分地址", "search", "--offline", "--src", "192.0.2.45", "--dst", "203.0.113.80/31", "--service", "443")
	write(cloud + "firewalls:\n  - name: branch-edge\n")
	run(4, "物理设备", query...)
	write(cloud + `  - id: second
    account_id: '2234567890000000'
    region: cn-hangzhou
    boundary: internet
    direction: in
    ip_version: '4'
`)
	dir := t.TempDir()
	raw, err := os.ReadFile("../../testdata/cloudfw/internet-in.json")
	if err != nil {
		t.Fatal(err)
	}
	second := filepath.Join(dir, "second.json")
	if err := os.WriteFile(second, []byte(strings.NewReplacer("lab-internet-in", "second", "1234567890000000", "2234567890000000").Replace(string(raw))), 0600); err != nil {
		t.Fatal(err)
	}
	run(0, "云观测", "cache", "import", second, "--cloud-target", "second")
	run(4, "多张策略表", query...)
}
