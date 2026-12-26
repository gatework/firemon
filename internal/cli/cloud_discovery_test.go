package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCloudDiscoveryUnknownTargetsKeepOriginalMatrix(t *testing.T) {
	env := map[string]string{"GATEWORK_DATA_HOME": t.TempDir(), "HOME": t.TempDir()}
	args := []string{"search", "--topology", "../../testdata/cloudfw/topology.yaml", "--offline",
		"--src", "192.0.2.44,192.0.2.45", "--dst", "203.0.113.80,a.example.org,b.example.org", "--service", "app:ssh"}
	code, out, diag := runEnv(t, env, "", args...)
	if code != 4 || !strings.Contains(out, "待确认范围") || !strings.Contains(out, "a.example.org") || !strings.Contains(out, "访问判定") {
		t.Fatalf("exit %d\n%s\n%s", code, out, diag)
	}
	check := func(page string, want int) {
		t.Helper()
		code, out, diag := runEnv(t, env, "", append(args, "--no-design", "--flow-page", page, "--json")...)
		var body struct {
			Result struct {
				FlowMatrix struct {
					Destinations int `json:"destination_items"`
					Combinations int
					Items        []struct {
						Dst          string
						Applications []string
					}
				} `json:"flow_matrix"`
			}
		}
		if err := json.Unmarshal([]byte(out), &body); err != nil || code != 4 {
			t.Fatalf("exit %d, %v\n%s\n%s", code, err, out, diag)
		}
		m := body.Result.FlowMatrix
		if m.Destinations != 3 || m.Combinations != 6 || len(m.Items) != want {
			t.Fatal(out)
		}
		if want > 0 && (m.Items[1].Dst != "a.example.org" || len(m.Items[1].Applications) != 1 || m.Items[1].Applications[0] != "ssh") {
			t.Fatal(out)
		}
	}
	check("1", 6)
	check("2", 0)
}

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
	run(3, "已拒绝", query...)
	run(4, "需确认", "search", "--device-config", hillstoneConf, "--src", "10.0.0.4", "--dst", "203.0.113.80", "--service", "443", "--no-design")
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

func TestCloudDiscoveryPreservesIndependentTargets(t *testing.T) {
	t.Parallel()
	env := map[string]string{"GATEWORK_DATA_HOME": t.TempDir(), "HOME": t.TempDir()}
	code, out, diag := runEnv(t, env, "", "search", "--topology", "../../testdata/cloudfw/topology.yaml", "--offline", "--src", "192.0.2.44", "--dst", "203.0.113.80", "--service", "443,app:ssh", "--flow-page", "1")
	if code != 4 || !strings.Contains(out, "本页 1 对") || !strings.Contains(out, "tcp/443  需确认") || !strings.Contains(out, "应用 ssh  需确认") || strings.Contains(out, "tcp/443（应用 ssh）") {
		t.Fatalf("mixed discovery: exit %d, %s%s", code, out, diag)
	}
}
