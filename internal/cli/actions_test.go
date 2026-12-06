package cli_test

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/firemon/internal/cli"
)

func TestActionFlagsRunNativeOperation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		schema string
		args   []string
	}{
		{"parse", []string{"config", "--inspect", "--device-config", paloaltoConf, "-v"}},
		{"usage", []string{"config", "--ip", "172.16.0.10", "--device-config", paloaltoConf, "-vv"}},
		{"predefined-service", []string{"config", "--vendor", "paloalto", "--services"}},
		{"audit", []string{"audit", "--rules", "--device-config", paloaltoConf}},
		{"health", []string{"audit", "--device-config", paloaltoConf, "--score"}},
		{"converge", []string{"audit", "--candidates", "--device-config", paloaltoConf}},
		{"converge.plan", []string{"audit", "--plan", "--device-config", paloaltoConf}},
		{"settings.show", []string{"--no-settings", "settings", "--show"}},
	} {
		t.Run(tc.schema, func(t *testing.T) {
			t.Parallel()
			code, out, diag := run(t, "", append(tc.args, "--json")...)
			if code != cli.ExitOK || !json.Valid(resultJSON(t, tc.schema, out)) {
				t.Fatalf("%v: exit %d %s%s", tc.args, code, out, diag)
			}
		})
	}
}

func TestActionFlagsBeforeSettings(t *testing.T) {
	t.Parallel()
	missing := filepath.Join(t.TempDir(), "missing-settings.yml")
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"search", "--src", "192.0.2.1"}, "缺少 --dst --service"},
		{[]string{"search", "--src", "192.0.2.1", "--dst", "198.51.100.25"}, "缺少 --service"},
		{[]string{"search", "--file="}, "--file 需要 CSV"},
		{[]string{"nat"}, "需要 --ip"},
		{[]string{"nat", "--ip", "not-an-ip"}, "--ip 无法识别"},
		{[]string{"nat", "--ip", "192.0.2.1", "--service", "80,invalid"}, "--service 无法识别"},
		{[]string{"block", "--service", "3306"}, "--src"},
		{[]string{"settings", "--show", "--import", "a.yml"}, "只选一个"},
		{[]string{"audit", "--score", "--finding", "1"}, "--finding"},
		{[]string{"config", "--inspect", "--ip", "192.0.2.1"}, "只选一个"},
		{[]string{"config", "--ip", "192.0.2.1", "--dump"}, "--dump"},
		{[]string{"snapshot", "--show", ""}, "--show"},
		{[]string{"hits", "--show", "fw1", "--name", "fw2"}, "--name"},
		{[]string{"settings", "--show=false"}, "--show"},
		{[]string{"order", "--verify", "a.order", "stray"}, "order --help"},
	} {
		code, out, diag := run(t, "", append(tc.args, "--settings", missing)...)
		if code != cli.ExitUsage || out != "" || !strings.Contains(diag, tc.want) || strings.Contains(diag, missing) {
			t.Errorf("%v: exit %d %s%s", tc.args, code, out, diag)
		}
	}
	code, out, diag := run(t, "", "order", "--verify", "--help-all", "--settings", missing)
	if code != cli.ExitOK || !strings.Contains(out, "--journal  ") || diag != "" {
		t.Errorf("action help without a file: exit %d %s%s", code, out, diag)
	}
}

func TestHelpDescribesActualInputModes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		command    string
		want, omit []string
	}{
		{"search", []string{"firemon search (--src 源地址 --dst 目的地址 --service 服务 | --file 工单.csv)", "--no-design", "-vv", "--command-timeout"}, []string{" xxx"}},
		{"block", []string{"至少填一端", "省略为任意地址", "全部服务", "--command-timeout"}, []string{" xxx"}},
		{"change", []string{"--apply 方案摘要 --confirm 方案摘要", "--show 引用", "--lease-ttl"}, []string{" xxx"}},
		{"hits", []string{"--import 计数文件 --name 成员名", "--show 成员名", "--ssh-user"}, []string{" xxx"}},
		{"nat", []string{"firemon nat --ip 地址", "--dst", "--service", "-v, --verbose", "--help-all"}, []string{" xxx", "--environment", "--topology", "--offline", "--cloud-target"}},
	} {
		code, out, diag := run(t, "", tc.command, "--help")
		if code != cli.ExitOK || diag != "" {
			t.Fatalf("%s: exit %d %s", tc.command, code, diag)
		}
		for _, text := range tc.want {
			if !strings.Contains(out, text) {
				t.Errorf("%s help missing %q", tc.command, text)
			}
		}
		for _, text := range tc.omit {
			if strings.Contains(out, text) {
				t.Errorf("%s short help contains %q", tc.command, text)
			}
		}
	}
}
