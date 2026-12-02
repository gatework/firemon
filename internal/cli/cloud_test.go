package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCloudOperatorLifecycle(t *testing.T) {
	env := map[string]string{"GATEWORK_DATA_HOME": t.TempDir(), "HOME": t.TempDir()}
	run := func(want int, args ...string) string {
		t.Helper()
		code, out, stderr := runEnv(t, env, "", args...)
		if code != want {
			t.Fatalf("%v: exit %d want %d\n%s\n%s", args, code, want, out, stderr)
		}
		return out
	}
	const data = "../../testdata/cloudfw/"
	topology := []string{"--cloud-target", "lab-internet-in", "--topology", data + "topology.yaml"}
	run(0, append([]string{"cache", "import", data + "internet-in.json"}, topology...)...)
	list := run(0, append([]string{"snapshot", "list", "--json"}, topology...)...)
	var refs struct{ Result []struct{ ID string } }
	if err := json.Unmarshal([]byte(list), &refs); err != nil || len(refs.Result) != 1 {
		t.Fatalf("snapshot refs %v: %s", err, list)
	}
	id := refs.Result[0].ID
	run(0, append([]string{"snapshot", "show", id}, topology...)...)
	outdir := t.TempDir()
	q := []string{"search", "--snapshot", id, "--src", "192.0.2.45", "--dst", "203.0.113.80", "--service", "443"}
	out := run(3, append(append(q, topology...), "--plan-out", outdir)...)
	if !strings.Contains(out, "lab-deny-office") || !strings.Contains(out, "delete policy ref") || strings.Contains(out, "引用对象") {
		t.Fatalf("default cloud report: %s", out)
	}
	q = []string{"search", "--cloud-snapshot", data + "internet-in.json", "--src", "192.0.2.45", "--dst", "203.0.113.80", "--service", "443", "-vv"}
	detail := run(3, q...)
	if !strings.Contains(detail, "引用对象") || strings.Index(detail, "引用对象") > strings.Index(detail, "命中策略") || !strings.Contains(detail, "官方 API 策略记录") {
		t.Fatal(detail)
	}
	files, err := filepath.Glob(filepath.Join(outdir, "*.cloudplan"))
	if err != nil || len(files) != 1 {
		t.Fatalf("plan files %v %v", files, err)
	}
	run(0, "change", "--show", files[0])
	base := strings.TrimSuffix(files[0], ".cloudplan")
	edit, err := os.ReadFile(base + ".fw")
	if err != nil {
		t.Fatal(err)
	}
	revised := filepath.Join(outdir, "reviewed.fw")
	if err = os.WriteFile(revised, []byte(strings.Replace(string(edit), "Firemon ACL", "OPS-183 HTTPS", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	edited := run(0, "change", "--plan", "--plan-file", files[0], "--script", revised, "--offline", "--json")
	var plan struct{ Result struct{ Digest string } }
	if err = json.Unmarshal([]byte(edited), &plan); err != nil || plan.Result.Digest == "" || plan.Result.Digest == filepath.Base(base) {
		t.Fatalf("edited digest %v: %s", err, edited)
	}
	if err = os.WriteFile(revised, []byte(strings.Replace(string(edit), "192.0.2.45/32", "192.0.2.0/24", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	code, _, _ := runEnv(t, env, "", "change", "--plan", "--plan-file", files[0], "--script", revised, "--offline")
	if code == 0 {
		t.Fatal("edited plan widened source")
	}
	run(2, "change", "--apply", plan.Result.Digest, "--confirm", filepath.Base(base))
	run(4, "order", "verify", files[0])
}

func TestCloudBoundaryReports(t *testing.T) {
	env := map[string]string{"GATEWORK_DATA_HOME": t.TempDir(), "HOME": t.TempDir()}
	const data = "../../testdata/cloudfw/"
	tests := []struct {
		args []string
		code int
		want string
	}{
		{[]string{"search", "--cloud-snapshot", data + "internet-in.json", "--src", "198.51.100.2", "--dst", "203.0.113.80", "--service", "443"}, 0, "缺省"},
		{[]string{"search", "--cloud-snapshot", data + "internet-in.json", "--src", "198.51.100.2", "--dst", "203.0.113.80", "--service", "443", "--require-explicit"}, 3, "create policy"},
		{[]string{"search", "--cloud-snapshot", data + "internet-in.json", "--src", "198.51.100.2", "--dst", "203.0.113.81", "--service", "443"}, 4, "需确认"},
		{[]string{"search", "--cloud-snapshot", data + "vpc.json", "--src", "10.0.0.5", "--dst", "10.1.0.5", "--service", "443"}, 0, "lab-vpc-log"},
		{[]string{"nat", "--cloud-snapshot", data + "nat.json", "--ip", "10.0.0.80", "--service", "tcp/8443"}, 0, "forward-example"},
		{[]string{"hits", "collect", "--cloud-snapshot", data + "internet-in.json"}, 0, "17"},
		{[]string{"audit", "--cloud-snapshot", data + "vpc.json"}, 0, "lab-vpc"},
		{[]string{"converge", "--cloud-snapshot", data + "vpc.json"}, 0, "lab-vpc"},
		{[]string{"parse", "--cloud-snapshot", data + "vpc.json"}, 0, "lab-vpc"},
		{[]string{"search", "--cloud-snapshot", data + "internet-in.json", "--device-config", hillstoneConf, "--src", "10.0.0.4", "--dst", "203.0.113.80", "--service", "443", "--no-design"}, 4, "设备出口 → 云互联网入站"},
	}
	for _, tt := range tests {
		code, out, errout := runEnv(t, env, "", tt.args...)
		if code != tt.code || !strings.Contains(out, tt.want) {
			t.Errorf("%v: exit %d wanted %d, %q\n%s\n%s", tt.args, code, tt.code, tt.want, out, errout)
		}
	}
}
