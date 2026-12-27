package cli_test

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/store/environment"
)

func TestCloudOperatorLifecycle(t *testing.T) {
	env := map[string]string{"GATEWORK_DATA_HOME": t.TempDir(), "HOME": t.TempDir(), "GATEWORK_ENVIRONMENT": "branch-lab"}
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
	run(0, append([]string{"cache", "import", data + "internet-in.json", "--journal", t.TempDir()}, topology...)...)
	list := run(0, append([]string{"snapshot", "list", "--json"}, topology...)...)
	var refs struct{ Result []struct{ ID string } }
	if err := json.Unmarshal([]byte(list), &refs); err != nil || len(refs.Result) != 1 {
		t.Fatalf("snapshot refs %v: %s", err, list)
	}
	id := refs.Result[0].ID
	run(0, append([]string{"snapshot", "show", id}, topology...)...)
	outdir := t.TempDir()
	q := []string{"search", "--snapshot", id, "--src", "192.0.2.45", "--dst", "203.0.113.80", "--service", "443"}
	review := run(4, append(q, topology...)...)
	if !strings.Contains(review, "lab-deny-office") || !strings.Contains(review, "--override-deny") || strings.Contains(review, "create policy") {
		t.Fatalf("implicit deny override: %s", review)
	}
	out := run(3, append(append(q, topology...), "--override-deny", "--plan-out", outdir)...)
	if !strings.Contains(out, "已通过配置模拟") || !strings.Contains(out, "delete policy ref") ||
		!strings.Contains(out, "命中策略 · Firemon 云策略脚本") || !strings.Contains(out, "      description \"Deny office HTTPS\"") ||
		!strings.Contains(out, "引用对象") || !strings.Contains(out, "访问判定") {
		t.Fatalf("default cloud report: %s", out)
	}
	q = []string{"search", "--cloud-snapshot", data + "internet-in.json", "--src", "192.0.2.45", "--dst", "203.0.113.80", "--service", "443", "--override-deny", "-vv"}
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
	rollback, err := os.ReadFile(base + ".rollback.fw")
	if err != nil {
		t.Fatal(err)
	}
	if !containsIndentedCloudScript(out, string(edit)) || !containsIndentedCloudScript(out, string(rollback)) {
		t.Fatal(out)
	}
	md := run(3, "search", "--cloud-snapshot", data+"internet-in.json", "--src", "192.0.2.45", "--dst", "203.0.113.80", "--service", "443", "--override-deny", "--format", "markdown")
	if !strings.Contains(md, "~~~~\n"+string(edit)+"~~~~") || !strings.Contains(md, "~~~~\n"+string(rollback)+"~~~~") ||
		!strings.Contains(md, "命中策略 · Firemon 云策略脚本") || !strings.Contains(md, "访问判定") {
		t.Fatal(md)
	}
	page := run(3, "search", "--cloud-snapshot", data+"internet-in.json", "--src", "192.0.2.45", "--dst", "203.0.113.80", "--service", "443", "--override-deny", "--flow-page", "1")
	if !strings.Contains(page, "访问判定") || !strings.Contains(page, "第 1/1 页") {
		t.Fatal(page)
	}
	revised := filepath.Join(outdir, "reviewed.fw")
	if err = os.WriteFile(revised, []byte(strings.Replace(string(edit), "Firemon ACL", "OPS-183 HTTPS", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	run(2, "change", "--plan", "--journal", t.TempDir(), "--plan-file", files[0], "--script", revised, "--offline", "--json")
	edited := run(0, "change", "--plan", "--plan-file", files[0], "--script", revised, "--offline", "--json")
	var plan struct{ Result struct{ Digest string } }
	if err = json.Unmarshal([]byte(edited), &plan); err != nil || plan.Result.Digest == "" || plan.Result.Digest == filepath.Base(base) {
		t.Fatalf("edited digest %v: %s", err, edited)
	}
	shown := run(0, "change", "--show", plan.Result.Digest, "--json")
	if !strings.Contains(shown, plan.Result.Digest) {
		t.Fatalf("external journal reference: %s", shown)
	}
	dbPath, err := environment.Path(bootstrap.VersionedDir(env["GATEWORK_DATA_HOME"]), "branch-lab")
	if err != nil {
		t.Fatal(err)
	}
	if err := environment.Read(t.Context(), dbPath, func(db *sql.DB) error {
		var module string
		err := db.QueryRowContext(t.Context(), "SELECT module FROM v1_plans WHERE plan_id=?", plan.Result.Digest).Scan(&module)
		if err == nil && module != "firemon" {
			t.Fatalf("plan owner: %q", module)
		}
		return err
	}); err != nil {
		t.Fatal(err)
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

func containsIndentedCloudScript(out, script string) bool {
	var terminal strings.Builder
	terminal.WriteByte('\n')
	for line := range strings.Lines(out) {
		terminal.WriteString(strings.TrimPrefix(line, "    "))
	}
	return strings.Contains(out, "\n    firemon-cloudfw 1\n") && strings.Contains(terminal.String(), "\n"+script)
}

func TestCloudSearchAtAndSameEndpoint(t *testing.T) {
	env := map[string]string{"GATEWORK_DATA_HOME": t.TempDir(), "HOME": t.TempDir()}
	at := "2026-11-30T10:00:00+08:00"
	args := []string{"search", "--cloud-snapshot", "../../testdata/cloudfw/internet-in.json",
		"--dst", "203.0.113.80", "--service", "443"}
	code, out, diag := runEnv(t, env, "", append(args, "--src", "192.0.2.45", "--at", at)...)
	if code != 3 || !strings.Contains(out, at) || !strings.Contains(out, "访问判定") || strings.Contains(out, "回退脚本") {
		t.Fatalf("exit %d\n%s\n%s", code, out, diag)
	}
	code, out, diag = runEnv(t, env, "", append(args, "--src", "203.0.113.80")...)
	if code != 0 || !strings.Contains(out, "同一主机") || strings.Contains(out, "已放通") || strings.Contains(out, "回退脚本") {
		t.Fatalf("exit %d\n%s\n%s", code, out, diag)
	}
}

func TestCloudSearchAtKeepsUnprovedSchedulePending(t *testing.T) {
	env := map[string]string{"GATEWORK_DATA_HOME": t.TempDir(), "HOME": t.TempDir()}
	fixture, err := os.ReadFile("../../testdata/cloudfw/internet-in.json")
	if err != nil {
		t.Fatal(err)
	}
	snapshot := filepath.Join(t.TempDir(), "scheduled.json")
	if err := os.WriteFile(snapshot, []byte(strings.Replace(string(fixture), "Permanent", "Temporary", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, diag := runEnv(t, env, "", "search", "--cloud-snapshot", snapshot, "--src", "192.0.2.45", "--dst", "203.0.113.80",
		"--service", "443", "--at", "2026-11-30T10:00:00+08:00")
	if code != 4 || !strings.Contains(out, "需确认") || strings.Contains(out, "已放通") || strings.Contains(out, "回退脚本") {
		t.Fatalf("exit %d\n%s\n%s", code, out, diag)
	}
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
		{[]string{"search", "--cloud-snapshot", data + "vpc.json", "--src", "10.0.0.5", "--dst", "10.1.0.5", "--service", "443", "-v"}, 0, "lab-vpc-log"},
		{[]string{"nat", "--cloud-snapshot", data + "nat.json", "--ip", "10.0.0.80", "--service", "tcp/8443"}, 0, "forward-example"},
		{[]string{"hits", "collect", "--cloud-snapshot", data + "internet-in.json"}, 0, "17"},
		{[]string{"audit", "--cloud-snapshot", data + "vpc.json"}, 0, "lab-vpc"},
		{[]string{"converge", "--cloud-snapshot", data + "vpc.json"}, 0, "lab-vpc"},
		{[]string{"parse", "--cloud-snapshot", data + "vpc.json"}, 0, "lab-vpc"},
		{[]string{"search", "--cloud-snapshot", data + "internet-in.json", "--device-config", hillstoneConf, "--src", "10.0.0.4", "--dst", "203.0.113.80", "--service", "443", "--no-design"}, 4, "需确认"},
	}
	for _, tt := range tests {
		code, out, errout := runEnv(t, env, "", tt.args...)
		if code != tt.code || !strings.Contains(out, tt.want) {
			t.Errorf("%v: exit %d wanted %d, %q\n%s\n%s", tt.args, code, tt.code, tt.want, out, errout)
		}
	}
}

func TestCloudRequesterSearch(t *testing.T) {
	env := map[string]string{"GATEWORK_DATA_HOME": t.TempDir(), "HOME": t.TempDir()}
	args := []string{"search", "--cloud-snapshot", "../../testdata/cloudfw/internet-in.json",
		"--src", "192.0.2.45,198.51.100.2", "--dst", "203.0.113.80", "--service", "443", "--no-design"}
	for _, format := range []string{"text", "markdown"} {
		t.Run(format, func(t *testing.T) {
			code, out, diag := runEnv(t, env, "", append(args, "--format", format)...)
			if code != 3 {
				t.Fatalf("exit %d\n%s\n%s", code, out, diag)
			}
			pairs := map[string]string{"192.0.2.45": "已拒绝", "198.51.100.2": "已放通"}
			for src, verdict := range pairs {
				got := false
				for line := range strings.Lines(out) {
					got = got || strings.Contains(line, src) && strings.Contains(line, "203.0.113.80") &&
						strings.Contains(line, "tcp/443") && strings.Contains(line, verdict)
				}
				if !got {
					t.Fatalf("no %s row for %s\n%s", verdict, src, out)
				}
			}
			for _, want := range []string{"部分放通", "已拒绝", "已放通", "lab-deny-office", "引用对象", "192.0.2.45", "198.51.100.2", "203.0.113.80", "tcp/443"} {
				if !strings.Contains(out, want) {
					t.Fatalf("missing %q\n%s", want, out)
				}
			}
			for _, absent := range []string{"lab-internet-in", "123456789", "拟议变更", "回退脚本"} {
				if strings.Contains(out, absent) {
					t.Fatalf("unexpected %q\n%s", absent, out)
				}
			}
		})
	}
}

func TestCloudRuleShowsItsExactFirstMatchTraffic(t *testing.T) {
	env := map[string]string{"GATEWORK_DATA_HOME": t.TempDir(), "HOME": t.TempDir()}
	data, err := os.ReadFile("../../testdata/cloudfw/internet-in.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture map[string]json.RawMessage
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	fallback := `{"uuid":"lab-allow-https","order":2,"source_type":"net","source":"0.0.0.0/0","destination_type":"net","destination":"203.0.113.80/32","proto":"TCP","dest_port_type":"port","dest_port":"443/443","applications":["ANY"],"action":"accept","release":"true"}`
	fixture["rules"] = json.RawMessage(strings.TrimSuffix(strings.TrimSpace(string(fixture["rules"])), "]") + "," + fallback + "]")
	body, err := json.Marshal(fixture)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "overlap.json")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"text", "markdown"} {
		code, out, diag := runEnv(t, env, "", "search", "--cloud-snapshot", path, "--src", "192.0.2.45,198.51.100.2",
			"--dst", "203.0.113.80", "--service", "443,8443", "--override-deny", "--format", format)
		blocks := strings.Split(out, "命中策略 · Firemon 云策略脚本")
		if code != 3 || len(blocks) != 3 {
			t.Fatalf("exit %d\n%s\n%s", code, out, diag)
		}
		allow, _, _ := strings.Cut(blocks[2], "拟议变更")
		if !strings.Contains(blocks[1], "192.0.2.45 → 203.0.113.80 tcp/443") || strings.Contains(blocks[1], "198.51.100.2") ||
			!strings.Contains(allow, "198.51.100.2 → 203.0.113.80 tcp/443") || strings.Contains(allow, "192.0.2.45") || strings.Contains(allow, "8443") {
			t.Fatal(out)
		}
	}
}

func TestCloudRequesterPaging(t *testing.T) {
	env := map[string]string{"GATEWORK_DATA_HOME": t.TempDir(), "HOME": t.TempDir()}
	var sources []string
	for n := 1; n <= 65; n++ {
		sources = append(sources, fmt.Sprintf("192.0.2.%d", n))
	}
	args := []string{"search", "--cloud-snapshot", "../../testdata/cloudfw/internet-in.json",
		"--src", strings.Join(sources, ","), "--dst", "203.0.113.80", "--service", "443", "--no-design"}
	code, out, diag := runEnv(t, env, "", args...)
	if code != 3 || !strings.Contains(out, "按范围汇总") || !strings.Contains(out, "共 2 页") {
		t.Fatalf("exit %d\n%s\n%s", code, out, diag)
	}
	code, out, diag = runEnv(t, env, "", append(args, "--flow-page", "2")...)
	if code != 3 || !strings.Contains(out, "192.0.2.65 → 203.0.113.80 tcp/443") ||
		!strings.Contains(out, "本页 1 对") || strings.Contains(out, "192.0.2.1 →") {
		t.Fatalf("exit %d\n%s\n%s", code, out, diag)
	}
}

func TestHybridRequesterUsesProvenSourceNAT(t *testing.T) {
	env := map[string]string{"GATEWORK_DATA_HOME": t.TempDir(), "HOME": t.TempDir()}
	path := syntheticHybridPhysical(t, false)
	args := []string{"search", "--cloud-snapshot", "../../testdata/cloudfw/internet-in.json", "--device-config", path,
		"--src", "10.0.0.4", "--dst", "203.0.113.80", "--service", "443", "--no-design"}
	code, out, diag := runEnv(t, env, "", args...)
	if code != 0 || !strings.Contains(out, "10.0.0.4 → 203.0.113.80 tcp/443  已放通") ||
		strings.Contains(out, "198.51.100.1") || strings.Contains(out, "203.0.113.2") {
		t.Fatalf("exit %d\n%s\n%s", code, out, diag)
	}
	code, out, diag = runEnv(t, env, "", append(args, "-v")...)
	if code != 0 || !strings.Contains(out, "设备出口 → 云互联网入站") || !strings.Contains(out, "198.51.100.1,203.0.113.2") {
		t.Fatalf("exit %d\n%s\n%s", code, out, diag)
	}
	at := "2026-11-30T10:00:00+08:00"
	code, out, diag = runEnv(t, env, "", append(args[:len(args)-1], "--at", at)...)
	if code != 0 || !strings.Contains(out, at) || !strings.Contains(out, "10.0.0.4 → 203.0.113.80 tcp/443  已放通") ||
		strings.Contains(out, "回退脚本") {
		t.Fatalf("exit %d\n%s\n%s", code, out, diag)
	}
}

func TestHybridOperatorIncludesMatchedCloudRule(t *testing.T) {
	env := map[string]string{"GATEWORK_DATA_HOME": t.TempDir(), "HOME": t.TempDir()}
	fixture, err := os.ReadFile("../../testdata/cloudfw/internet-in.json")
	if err != nil {
		t.Fatal(err)
	}
	snapshot := filepath.Join(t.TempDir(), "snat.json")
	data := strings.Replace(string(fixture), `"192.0.2.0/24"`, `"198.51.100.1/32","203.0.113.2/32"`, 1)
	if err := os.WriteFile(snapshot, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"search", "--cloud-snapshot", snapshot, "--device-config", syntheticHybridPhysical(t, false),
		"--src", "10.0.0.4", "--dst", "203.0.113.80", "--service", "443"}
	code, out, diag := runEnv(t, env, "", args...)
	_, cloudOutput, _ := strings.Cut(out, "云端策略")
	if code != 4 || !strings.Contains(cloudOutput, "\n    policy uuid \"lab-deny-office\" priority 1\n") ||
		!strings.Contains(cloudOutput, "10.0.0.4 → 203.0.113.80 tcp/443") || strings.Contains(out, "回退脚本") {
		t.Fatalf("exit %d\n%s\n%s", code, out, diag)
	}
	code, out, diag = runEnv(t, env, "", append(args, "--no-design")...)
	if code != 3 || !strings.Contains(out, "已拒绝") || strings.Contains(out, "lab-deny-office") {
		t.Fatalf("exit %d\n%s\n%s", code, out, diag)
	}
	data = strings.Replace(string(fixture), `"192.0.2.0/24"`, `"198.51.100.1/32"`, 1)
	if err := os.WriteFile(snapshot, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, diag = runEnv(t, env, "", args...)
	_, cloudOutput, _ = strings.Cut(out, "云端策略")
	if code != 4 || !strings.Contains(cloudOutput, "云端策略匹配范围") ||
		!strings.Contains(cloudOutput, "198.51.100.1 → 203.0.113.80 tcp/443") ||
		!strings.Contains(cloudOutput, "原始范围待核对") || strings.Contains(cloudOutput, "10.0.0.4 →") {
		t.Fatalf("exit %d\n%s\n%s", code, out, diag)
	}
}

func TestHybridReviewSuppressesPhysicalChanges(t *testing.T) {
	env := map[string]string{"GATEWORK_DATA_HOME": t.TempDir(), "HOME": t.TempDir()}
	path := syntheticHybridPhysical(t, true)
	cloud, err := os.ReadFile("../../testdata/cloudfw/internet-in.json")
	if err != nil {
		t.Fatal(err)
	}
	snapshot := filepath.Join(t.TempDir(), "unprotected.json")
	if err := os.WriteFile(snapshot, []byte(strings.Replace(string(cloud), `"protected": true`, `"protected": false`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"search", "--device-config", path, "--src", "10.0.0.4", "--dst", "203.0.113.80", "--service", "443", "--override-deny"}
	code, out, diag := runEnv(t, env, "", args...)
	if code != 3 || !strings.Contains(out, "回退命令") {
		t.Fatalf("physical control exit %d\n%s\n%s", code, out, diag)
	}
	for _, format := range []string{"text", "markdown", "json"} {
		code, out, diag := runEnv(t, env, "", append(args, "--cloud-snapshot", snapshot, "--format", format)...)
		if code != 4 {
			t.Fatalf("exit %d\n%s\n%s", code, out, diag)
		}
		for _, text := range []string{"回退命令", "变更命令", `"scripts"`, `"planned"`, `"commands"`, `"rollback"`} {
			if strings.Contains(out, text) {
				t.Fatalf("unapproved %q in %s report\n%s", text, format, out)
			}
		}
	}
}

func syntheticHybridPhysical(t *testing.T, deny bool) string {
	t.Helper()
	data, err := os.ReadFile(hillstoneConf)
	if err != nil {
		t.Fatal(err)
	}
	config := strings.Replace(string(data), "  application \"HTTPS\"\n  unknown-keyword 42\n", "", 1)
	if deny {
		config = strings.Replace(config, "rule id 9\n  action permit", "rule id 9\n  action deny", 1)
	}
	path := filepath.Join(t.TempDir(), "stone.conf")
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestHybridRequesterSearchUsesOriginalPacket(t *testing.T) {
	env := map[string]string{"GATEWORK_DATA_HOME": t.TempDir(), "HOME": t.TempDir()}
	args := []string{"search", "--cloud-snapshot", "../../testdata/cloudfw/internet-in.json", "--device-config", hillstoneConf,
		"--src", "10.0.0.4", "--dst", "203.0.113.80", "--service", "443", "--no-design"}
	for _, format := range []string{"text", "markdown"} {
		t.Run(format, func(t *testing.T) {
			code, out, diag := runEnv(t, env, "", append(args, "--format", format)...)
			if code != 4 || !strings.Contains(out, "需确认") || !strings.Contains(out, "10.0.0.4") {
				t.Fatalf("exit %d\n%s\n%s", code, out, diag)
			}
			for _, absent := range []string{"已放通", "lab-fw1", "lab-internet-in", "untrust", "198.51.100.1", "203.0.113.2"} {
				if strings.Contains(out, absent) {
					t.Fatalf("unexpected %q\n%s", absent, out)
				}
			}
		})
	}
}

func TestCloudServicePreservesProtocolNumber(t *testing.T) {
	env := map[string]string{"HOME": t.TempDir()}
	b, err := os.ReadFile("../../testdata/cloudfw/internet-in.json")
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "tcp-47.json")
	if err := os.WriteFile(file, []byte(strings.Replace(string(b), "443/443", "47/47", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		input, verdict, service string
		code                    int
	}{{"proto/47", "allowed", "ip/47", 0}, {"47", "denied", "tcp/47", 3}} {
		code, out, diag := runEnv(t, env, "", "search", "--json", "--no-design", "--cloud-snapshot", file,
			"--src", "192.0.2.45", "--dst", "203.0.113.80", "--service", tc.input)
		var doc struct {
			Result struct {
				Intent   struct{ Service string }
				Decision struct{ Verdict string }
			}
		}
		if code != tc.code || json.Unmarshal([]byte(out), &doc) != nil || doc.Result.Intent.Service != tc.service || doc.Result.Decision.Verdict != tc.verdict {
			t.Errorf("%s: exit %d, %s, %s", tc.input, code, out, diag)
		}
	}
}
