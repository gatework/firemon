package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/firemon/internal/cli"
)

func TestUsageSingleFileAndSnapshotSelection(t *testing.T) {
	t.Parallel()
	env, id := importFirewallFiles(t, "stone", hillstoneConf, "pan", paloaltoConf)
	for _, tc := range []struct {
		source, want []string
	}{
		{[]string{"--device-config", hillstoneConf}, []string{"lab-fw1"}},
		{[]string{"--snapshot", id}, []string{"pan", "stone"}},
		{[]string{"--snapshot", id, "--select", "id=pan"}, []string{"pan"}},
	} {
		code, out, diag := runEnv(t, env, "", slices.Concat([]string{"usage", "--addr", "172.16.0.10", "--json"}, tc.source)...)
		var targets []struct {
			Evaluated struct{ Name string } `json:"evaluated_member"`
		}
		if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "usage", out), &targets) != nil {
			t.Fatalf("usage %v: %d %s%s", tc.source, code, out, diag)
		}
		var got []string
		for _, target := range targets {
			got = append(got, target.Evaluated.Name)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%v evaluated %v, want %v", tc.source, got, tc.want)
		}
	}
}

func TestNATScopedSnapshotEvidence(t *testing.T) {
	t.Parallel()
	env, id := importFirewallFiles(t, "edge", hillstoneConf)
	args := []string{"nat", "--snapshot", id, "--select", "id=edge", "--ip", "198.51.100.80", "--service", "tcp/80", "--src", "203.0.113.9"}
	code, out, diag := runEnv(t, env, "", slices.Concat(args, []string{"--dst", "198.51.100.80", "--virtual-router", "trust-vr", "--verbose"})...)
	if code != cli.ExitOK || !strings.Contains(out, "快照 "+id) || !strings.Contains(out, "dnatrule id 1 ") || !strings.Contains(out, "命中范围  源 203.0.113.9") {
		t.Fatalf("scoped NAT evidence: %d %s%s", code, out, diag)
	}
	code, out, diag = runEnv(t, env, "", append(args, "--dst", "203.0.113.224", "--json")...)
	var result struct {
		Mappings       []json.RawMessage
		Candidates     []json.RawMessage
		CheckedMembers int `json:"checked_members"`
	}
	if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "nat", out), &result) != nil || len(result.Mappings)+len(result.Candidates) != 0 || result.CheckedMembers != 1 {
		t.Fatalf("different destination: %d %s%s", code, out, diag)
	}
	for _, flag := range []string{"--src", "--dst", "--virtual-router"} {
		code, out, diag = runEnv(t, env, "", append(args, flag, "absent")...)
		if code != cli.ExitUsage || out != "" || !strings.Contains(diag, "absent") && !strings.Contains(diag, flag) {
			t.Errorf("%s: %d %s%s", flag, code, out, diag)
		}
	}
}

func TestNATFleetOnlyReportsFirewallsOnThePath(t *testing.T) {
	t.Parallel()
	dir := firewallFiles(t, "inside", hillstoneConf, "gateway", hillstoneConf, "remote", hillstoneConf)
	path := filepath.Join(dir, "remote-192.0.2.3.txt")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	remote := strings.NewReplacer(
		`from address-book "lan" to address-book "Any"`, `from address-book "Any" to address-book "Any"`,
		"from ip 10.1.0.0/16", "from ip 10.0.0.0/8",
		"trans-to ip 172.16.0.10 port", "trans-to ip 10.0.0.7 port",
	).Replace(string(b))
	remote += "\nip vrouter \"trust-vr\"\n  dnatrule id 999 from ip 172.16.0.9/32 to address-book \"Any\" service \"Any\" trans-to ip 198.51.100.62\nexit\n"
	if err := os.WriteFile(path, []byte(remote), 0600); err != nil {
		t.Fatal(err)
	}
	topology := filepath.Join(dir, "fleet.yml")
	const roster = `firewalls:
  - {name: inside, host: 192.0.2.1, protected: [{zone: trust, networks: [10.0.0.0/24]}]}
  - {name: gateway, host: 192.0.2.2, protected: [{zone: trust, networks: [10.0.0.0/24]}]}
  - {name: remote, host: 192.0.2.3, protected: [{zone: dmz, networks: [172.16.0.0/16]}]}
`
	if err := os.WriteFile(topology, []byte(roster), 0600); err != nil {
		t.Fatal(err)
	}
	env, id := importFirewallDir(t, dir, "--topology", topology)
	base := []string{"nat", "--snapshot", id}
	args := slices.Concat(base, []string{"--ip", "10.0.0.5", "--dst", "203.0.113.9", "--service", "443"})
	for _, mode := range [][]string{nil, {"-v"}, {"-vv"}, {"-v", "--json"}, {"--verbose=true", "--json"}} {
		code, body, diag := runEnv(t, env, "", slices.Concat(args, mode)...)
		if code != cli.ExitOK || !strings.Contains(body, "inside") || !strings.Contains(body, "gateway") ||
			strings.Contains(body, "remote") || strings.Contains(body, "192.0.2.3") {
			t.Fatalf("shared owners, mode %v: %d %s%s", mode, code, body, diag)
		}
		if slices.Equal(mode, []string{"-v"}) && (strings.Count(body, "规则原文") != 2 || strings.Contains(body, "snatrule id 2")) {
			t.Fatalf("verbose included a rule without a first match: %s", body)
		}
	}
	for _, mode := range []string{"-v", "-vv"} {
		code, body, diag := runEnv(t, env, "", slices.Concat(base, []string{"--ip", "10.0.0.5", mode})...)
		if code != cli.ExitOK || strings.Contains(body, "remote") || strings.Contains(body, "dnatrule id 999") {
			t.Fatalf("wildcard destination attributed to a foreign site, %s: %d %s%s", mode, code, body, diag)
		}
	}
	args = slices.Concat(base, []string{"--ip", "10.0.0.5", "--src", "172.16.0.9", "--service", "445", "-v"})
	rc, out, msg := runEnv(t, env, "", args...)
	if rc != cli.ExitOK || !strings.Contains(out, "remote") || !strings.Contains(out, "dnatrule id 999") {
		t.Fatalf("wildcard destination on the named client's firewall: %d %s%s", rc, out, msg)
	}
	// A distinct, explicit publication on the other site still belongs to
	// the backend, even though that site does not own its source network.
	args = slices.Concat(base, []string{"--ip", "10.0.0.7", "--src", "203.0.113.9", "--service", "8080", "-v"})
	code, body, diag := runEnv(t, env, "", args...)
	if code != cli.ExitOK || !strings.Contains(body, "remote") || !strings.Contains(body, "198.51.100.80 tcp/80,tcp/8080 → 10.0.0.7 tcp/8080") || strings.Contains(body, "出站 SNAT") {
		t.Fatalf("explicit publication outside the source owners: %d %s%s", code, body, diag)
	}
}

func TestNATLookupUnknownPublishedServer(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile(paloaltoConf)
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(t.TempDir(), "edge.conf")
	// A public service restricted to one source network and an unresolved backend.
	src := strings.ReplaceAll(string(b), "dnat-web source any", "dnat-web source 192.0.2.0/24")
	src = strings.ReplaceAll(src, "dnat-web destination-translation translated-address web-01", "dnat-web destination-translation translated-address unknown-host")
	if err := os.WriteFile(config, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"nat", "--device-config", config, "--ip", "198.51.100.80", "--service", "tcp/80"}
	code, out, diag := run(t, "", args...)
	if code != cli.ExitUndecided || !strings.Contains(out, "无法从当前配置确定") || strings.Contains(out, "公网 DNAT") {
		t.Fatalf("unresolved translation reported as an address: %d %s%s", code, out, diag)
	}
	args = append(args, "-v")
	code, out, diag = run(t, "", args...)
	if code != cli.ExitUndecided || !strings.Contains(out, "未解析地址") || strings.Contains(out, "接口地址") || !strings.Contains(out, "来源 192.0.2.0/24") {
		t.Fatalf("unknown backend: %d %s%s", code, out, diag)
	}
	code, out, diag = run(t, "", append(args, "--json")...)
	var targets []struct {
		Entries []struct {
			Mode string   `json:"translation_mode"`
			From []string `json:"from_zones"`
		}
	}
	if code != cli.ExitUndecided || json.Unmarshal(natSection(t, out, "candidates"), &targets) != nil || len(targets) != 1 || len(targets[0].Entries) != 1 {
		t.Fatalf("NAT JSON: %d %s%s", code, out, diag)
	}
	e := targets[0].Entries[0]
	if e.Mode != "address" || !slices.Equal(e.From, []string{"untrust"}) {
		t.Errorf("unexpected scope: %+v", e)
	}
}

func TestNATLookupShadowingByRequestedService(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile(paloaltoConf)
	if err != nil {
		t.Fatal(err)
	}
	network, _, _ := strings.Cut(string(b), "set rulebase nat rules")
	config := filepath.Join(t.TempDir(), "ports.conf")
	const rules = `set service http-only protocol tcp port 80
set service https-from-1024 protocol tcp port 443 source-port 1024
set service web-ports protocol tcp port 80,443
set service-group first-ports members [ http-only https-from-1024 ]
set rulebase nat rules first source 203.0.113.1
set rulebase nat rules first destination public-web
set rulebase nat rules first service first-ports
set rulebase nat rules first destination-translation translated-address web-01
set rulebase nat rules fallback source 203.0.113.1
set rulebase nat rules fallback destination public-web
set rulebase nat rules fallback service web-ports
set rulebase nat rules fallback destination-translation translated-address web-02
set rulebase nat rules fallback destination-translation translated-port 8443
`
	if err := os.WriteFile(config, []byte(network+rules), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ ip, service, state, shadowedBy string }{
		{"198.51.100.80", "tcp/80", "shadowed", "first"},
		{"198.51.100.80", "tcp/443", "partially-shadowed", "first"},
		{"172.16.0.11", "tcp/8443<-1024", "shadowed", "first"},
		{"172.16.0.11", "tcp/8443<-1025", "partially-shadowed", "first"},
	} {
		code, out, diag := run(t, "", "nat", "--device-config", config, "--ip", tc.ip, "--service", tc.service, "-vv", "--json")
		var targets []struct {
			Entries []struct {
				ID         string `json:"rule_id"`
				State      string
				ShadowedBy string `json:"shadowed_by"`
			}
		}
		if code != cli.ExitOK || json.Unmarshal(natSection(t, out, "rule_evidence"), &targets) != nil || len(targets) != 1 {
			t.Fatalf("%s/%s: %d %s%s", tc.ip, tc.service, code, out, diag)
		}
		matched := false
		for _, u := range targets[0].Entries {
			if u.ID == "fallback" && u.State == tc.state && u.ShadowedBy == tc.shadowedBy {
				matched = true
			}
		}
		if !matched {
			t.Errorf("%s %s: expected fallback %s, found %+v", tc.ip, tc.service, tc.state, targets[0].Entries)
		}
	}
}

func TestNATLookupStaticBehindDestinationRule(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile(paloaltoConf)
	if err != nil {
		t.Fatal(err)
	}
	// Both rules publish the same address. Only the earlier dynamic rule
	// limits the service. The fixture also has an unresolved next-VR route.
	base := strings.ReplaceAll(string(b), "public-web ip-netmask 198.51.100.80", "public-web ip-netmask 198.51.100.11")
	routed := strings.Join(slices.DeleteFunc(strings.Split(base, "\n"), func(line string) bool {
		return strings.Contains(line, "static-route lab ")
	}), "\n")
	for _, tc := range []struct{ config, ip, service, state string }{
		{routed, "198.51.100.11", "tcp/80", "查询范围被前面的规则 dnat-web 完全覆盖"},
		{routed, "172.16.0.11", "tcp/80", "查询范围被前面的规则 dnat-web 完全覆盖"},
		{routed, "198.51.100.11", "tcp/443", "已启用，未发现完整遮蔽"},
		{base, "198.51.100.11", "tcp/80", "可能匹配，配置不足以确认"},
	} {
		config := filepath.Join(t.TempDir(), "static.conf")
		if err := os.WriteFile(config, []byte(tc.config), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, diag := run(t, "", "nat", "--device-config", config, "--ip", tc.ip, "--service", tc.service, "-vv")
		if code != cli.ExitOK || !strings.Contains(out, "静态 NAT static-web（第 3 条），内部源区域 任意，映射可见区域 untrust，"+tc.state) {
			t.Errorf("%s %s: %d %s%s", tc.ip, tc.service, code, out, diag)
		}
	}
}

func TestNATLookupExemptionByAddressSide(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile(paloaltoConf)
	if err != nil {
		t.Fatal(err)
	}
	network, _, _ := strings.Cut(string(b), "set rulebase nat rules")
	const rules = `set rulebase nat rules to-server from trust
set rulebase nat rules to-server to untrust
set rulebase nat rules to-server source any
set rulebase nat rules to-server destination 198.51.100.99
set rulebase nat rules from-client from trust
set rulebase nat rules from-client to untrust
set rulebase nat rules from-client source 10.0.0.19
set rulebase nat rules from-client destination any
`
	config := filepath.Join(t.TempDir(), "exemptions.conf")
	if err := os.WriteFile(config, []byte(network+rules), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ip                   string
		toServer, fromClient bool
	}{
		{"198.51.100.99", true, true},  // explicit destination, eligible wildcard destination
		{"198.51.100.77", false, true}, // untrust cannot match a wildcard source restricted to trust
		{"10.0.0.19", true, true},      // eligible wildcard source, explicit source
		{"10.0.0.9", true, false},      // trust cannot match a wildcard destination restricted to untrust
		{"172.16.0.10", false, false},  // the DMZ belongs to neither wildcard's zones
	} {
		code, out, diag := run(t, "", "nat", "--device-config", config, "--ip", tc.ip, "-vv")
		if code != cli.ExitOK || strings.Contains(out, "NAT 规则 to-server") != tc.toServer ||
			strings.Contains(out, "NAT 规则 from-client") != tc.fromClient {
			t.Errorf("%s: %d %s%s", tc.ip, code, out, diag)
		}
	}
}

func TestNATPositionAgreesWithSearch(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ config, addr, lookup, path string }{
		{hillstoneConf, "198.51.100.80", "NAT 规则 1（第 1 条）", "目的 NAT 1（第 1 条，"},
		{hillstoneConf, "198.51.100.10", "静态 NAT 1（第 1 条）", "目的 NAT（静态映射） 1（第 1 条，"},
		{paloaltoConf, "198.51.100.80", "NAT 规则 dnat-web（第 1 条）", "目的 NAT dnat-web（第 1 条，"},
		{paloaltoConf, "198.51.100.11", "静态 NAT static-web（第 3 条）", "目的 NAT（静态映射） static-web（第 3 条，"},
	} {
		code, out, diag := run(t, "", "nat", "--device-config", tc.config, "--ip", tc.addr, "--service", "tcp/80", "-v")
		if code != cli.ExitOK || !strings.Contains(out, tc.lookup) {
			t.Errorf("NAT lookup %s: %d %s%s", tc.addr, code, out, diag)
		}
		code, out, diag = run(t, "", "search", "--device-config", tc.config, "--src", "203.0.113.1", "--dst", tc.addr, "--service", "80", "--no-design", "-vv")
		if (code != cli.ExitOK && code != cli.ExitFindings) || !strings.Contains(out, tc.path) {
			t.Errorf("search %s: %d %s%s", tc.addr, code, out, diag)
		}
	}
}

// Reverse lookup quotes the same original service the forwarding engine evaluates.
// A neighbouring unpublished port has neither a DNAT hit nor an exportable plan.
func TestPublishedConnectionBothSides(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ config, id, publicServices, definition string }{
		{hillstoneConf, "1", "tcp/80,tcp/8080", "dnatrule id 1 "},
		{paloaltoConf, "dnat-web", "tcp/80,tcp/8080", "set rulebase nat rules dnat-web "},
	} {
		for _, side := range []struct{ ip, port, role, before string }{
			{"198.51.100.80", "tcp/80", "inbound", "tcp/80"},
			{"172.16.0.10", "tcp/8080", "published", tc.publicServices},
			{"198.51.100.80", "tcp/81", "", ""},
		} {
			code, out, diag := run(t, "", "nat", "--device-config", tc.config, "--src", "203.0.113.9", "--ip", side.ip, "--service", side.port, "--json")
			var devices []struct {
				Entries []struct {
					ID          string `json:"rule_id"`
					Role, State string
					Query       struct{ Src, Dst, Service string }
					After       string   `json:"query_service_after"`
					Source      []string `json:"rule_configuration"`
				}
			}
			if code != cli.ExitOK || json.Unmarshal(natSection(t, out, "mappings"), &devices) != nil || len(devices) > 1 || (len(devices) == 1) != (side.role != "") {
				t.Fatalf("lookup %s %s/%s: %d %s%s", tc.config, side.ip, side.port, code, out, diag)
			}
			if len(devices) == 0 {
				continue
			}
			found := false
			for _, u := range devices[0].Entries {
				if u.ID != tc.id || (u.Role != "inbound" && u.Role != "published") {
					continue
				}
				found = true
				if u.Role != side.role || u.State != "active" || u.Query.Src != "203.0.113.9" || u.Query.Dst != "198.51.100.80" ||
					u.Query.Service != side.before || u.After != "tcp/8080" || !strings.Contains(strings.Join(u.Source, "\n"), tc.definition) {
					t.Errorf("%s %s/%s: %+v", tc.config, side.ip, side.port, u)
				}
			}
			if found != (side.role != "") {
				t.Errorf("%s %s/%s: found %v", tc.config, side.ip, side.port, found)
			}
		}
		for _, port := range []string{"80", "81"} {
			dir := t.TempDir()
			code, out, diag := run(t, "", "search", "--device-config", tc.config, "--host", "192.0.2.2", "--src", "203.0.113.9", "--dst", "198.51.100.80", "--service", "tcp/"+port, "--plan-out", filepath.Join(dir, "plans"), "-vv")
			if port == "80" {
				if code != cli.ExitOK || !strings.Contains(out, "目的 NAT "+tc.id+"（第 1 条") || !strings.Contains(out, "web-in") {
					t.Errorf("concrete published flow %s: %d %s%s", tc.config, code, out, diag)
				}
			} else {
				files, err := os.ReadDir(dir)
				if code != cli.ExitUndecided || strings.Contains(out, "目的 NAT "+tc.id+"（") || err != nil || len(files) != 0 {
					t.Errorf("neighbouring flow %s: %d files=%v, %s%s", tc.config, code, files, out, diag)
				}
			}
		}
	}
}

func TestNATLookupUnverifiedStaticOffset(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(hillstoneConf)
	if err != nil {
		t.Fatal(err)
	}
	// A /24 mapped to one host cannot supply a one-to-one offset for .42.
	config := strings.Replace(string(raw), "virtual ip 198.51.100.10/32 real ip 172.16.0.11/32",
		"virtual ip 198.51.100.0/24 real ip 172.16.0.11/32", 1)
	path := filepath.Join(t.TempDir(), "invalid-static.conf")
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, diag := run(t, "", "nat", "--device-config", path, "--ip", "198.51.100.42", "-v")
	if code != cli.ExitUndecided || !strings.Contains(out, "⇒ 内部 未解析地址") ||
		!strings.Contains(out, "可能匹配") || strings.Contains(out, "172.16.0.53") {
		t.Fatalf("unexpected static mapping: exit %d, %s %s", code, out, diag)
	}
}

func TestNATLookupNativeTablesWithReusedIDs(t *testing.T) {
	t.Parallel()
	const config = `show configuration
ip vrouter "blue"
  dnatrule id 1 from address-book "Any" to ip 198.51.100.80/32 service "HTTP" trans-to ip 10.0.0.1 port 8080
  snatrule id 1 from ip 10.0.0.1 to address-book "Any" trans-to ip 198.51.100.10 mode dynamicport
exit
ip vrouter "red"
  dnatrule id 1 from address-book "Any" to ip 198.51.100.80/32 service "HTTP" trans-to ip 10.0.0.2 port 8080
exit
`
	path := filepath.Join(t.TempDir(), "edge.conf")
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, vr := range []string{"", "blue", "red"} {
		args := []string{"nat", "--device-config", path, "--ip", "198.51.100.80", "--service", "tcp/80", "-v", "--json"}
		if vr != "" {
			args = append(args, "--virtual-router", vr)
		}
		code, out, diag := run(t, "", args...)
		var devices []struct {
			Entries []struct {
				ID         string `json:"rule_id"`
				Translated string
				VR         string   `json:"virtual_router"`
				Native     []string `json:"rule_configuration"`
			}
		}
		if code != cli.ExitUndecided || json.Unmarshal(natSection(t, out, "candidates"), &devices) != nil || len(devices) != 1 {
			t.Fatalf("%s: %d %s%s", vr, code, out, diag)
		}
		seen := map[string]bool{}
		for _, u := range devices[0].Entries {
			expected := map[string]string{"blue": "10.0.0.1", "red": "10.0.0.2"}[u.VR]
			if expected == "" || u.ID != "1" || u.Translated != expected || len(u.Native) != 1 || !strings.Contains(u.Native[0], "dnatrule id 1 ") || !strings.Contains(u.Native[0], "trans-to ip "+expected+" port 8080") {
				t.Errorf("lookup in %q: %+v", vr, u)
			}
			seen[u.VR] = true
		}
		if vr == "" && len(seen) != 2 || vr != "" && (len(seen) != 1 || !seen[vr]) {
			t.Errorf("lookup in %q returned %v", vr, seen)
		}
	}
}

func TestNATLookupWithoutForwardingTable(t *testing.T) {
	t.Parallel()
	const raw = "set rulebase nat rules incomplete destination 198.51.100.5\nset rulebase nat rules incomplete source unknown-client\nset rulebase nat rules incomplete destination-translation translated-address 10.0.0.5\n"
	path := filepath.Join(t.TempDir(), "policy.conf")
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, diag := run(t, "", "nat", "--device-config", path, "--ip", "198.51.100.5", "--src", "203.0.113.9", "--virtual-router", "default", "-v")
	if code != cli.ExitUndecided || !strings.Contains(out, "NAT 规则 incomplete") || !strings.Contains(out, "可能匹配") || !strings.Contains(out, "unknown-client") {
		t.Fatalf("NAT-only export lost its possible match: %d %s%s", code, out, diag)
	}
}

func TestPublicationStillSubjectToAccessPolicy(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ config, permit, deny, id string }{
		{hillstoneConf, "rule id 1\n  action permit", "rule id 1\n  action deny", "1"},
		{paloaltoConf, "web-in action allow", "web-in action deny", "dnat-web"},
	} {
		raw, err := os.ReadFile(tc.config)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "edge.conf")
		if err := os.WriteFile(path, []byte(strings.Replace(string(raw), tc.permit, tc.deny, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, diag := run(t, "", "nat", "--device-config", path, "--ip", "198.51.100.80", "--src", "203.0.113.9", "--service", "tcp/80", "-v")
		if code != cli.ExitOK || !strings.Contains(out, "NAT 规则 "+tc.id+"（第 1 条）") || !strings.Contains(out, "访问复核") {
			t.Fatalf("mapping %s: %d %s%s", tc.config, code, out, diag)
		}
		code, out, diag = run(t, "", "search", "--device-config", path, "--src", "203.0.113.9", "--dst", "198.51.100.80", "--service", "tcp/80", "--no-design", "-vv")
		if code != cli.ExitFindings || !strings.Contains(out, "目的 NAT "+tc.id+"（第 1 条") || !strings.Contains(out, "命中拒绝策略") || !strings.Contains(out, "web-in") {
			t.Errorf("denied published connection %s: %d %s%s", tc.config, code, out, diag)
		}
	}
}

// The client reaches the publication through a different device and routing table.
func TestNATFollowupIncludesClientFirewall(t *testing.T) {
	t.Parallel()
	const branch = `show configuration running
Building configuration.
Running configuration:
# global configuration version: 4500
Version 5.5R10
hostname "branch"
ip vrouter "branch-vr"
  ip route 0.0.0.0/0 203.0.113.2
exit
zone "clients"
  vrouter "branch-vr"
exit
zone "uplink"
  vrouter "branch-vr"
exit
interface ethernet0/0
  zone "clients"
  ip address 192.0.2.1 255.255.255.0
exit
interface ethernet0/1
  zone "uplink"
  ip address 203.0.113.1 255.255.255.252
exit
rule id 72
  action deny
  src-zone "clients"
  dst-zone "uplink"
  src-addr "Any"
  dst-addr "Any"
  service "Any"
  name "deny-client"
exit
`
	const roster = `firewalls:
  - name: branch
    host: 192.0.2.241
    protected:
      - {zone: clients, virtual_router: branch-vr, networks: [192.0.2.0/24]}
  - name: edge
    host: 192.0.2.242
    protected:
      - {zone: dmz, virtual_router: trust-vr, networks: [172.16.0.0/16]}
`
	dir := t.TempDir()
	edge, err := os.ReadFile(hillstoneConf)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "fleet.yml")
	for name, body := range map[string]string{"branch-192.0.2.241.txt": branch, "edge-192.0.2.242.txt": string(edge), "fleet.yml": roster} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	env, id := importFirewallDir(t, dir, "--topology", path)
	code, out, diag := runEnv(t, env, "", "nat", "--no-settings", "--snapshot", id, "--virtual-router", "trust-vr", "--ip", "172.16.0.10", "--service", "tcp/8080", "--src", "192.0.2.7", "-v")
	if code != cli.ExitOK {
		t.Fatalf("NAT lookup %d: %s", code, diag)
	}
	for line := range strings.Lines(out) {
		_, next, ok := strings.Cut(line, "访问复核：")
		if !ok {
			continue
		}
		args := followupArgs(t, strings.TrimSpace(next))
		code, body, msg := runEnv(t, env, "", args...)
		if code != cli.ExitFindings || !strings.Contains(body, "拒绝") || !strings.Contains(body, "deny-client") || !strings.Contains(body, "web-in") {
			t.Fatalf("wrong business verdict for %s: exit %d\n%s%s", next, code, body, msg)
		}
		code, body, msg = runEnv(t, env, "", append(args, "-vv")...)
		if code != cli.ExitFindings || !strings.Contains(body, "deny-client") || !strings.Contains(body, "web-in") {
			t.Fatalf("wrong path for %s: exit %d\n%s%s", next, code, body, msg)
		}
		return
	}
	t.Fatalf("published port has no client review: %s", out)
}

func natSection(t *testing.T, output, section string) json.RawMessage {
	t.Helper()
	var result map[string]json.RawMessage
	if err := json.Unmarshal(resultJSON(t, "nat", output), &result); err != nil {
		t.Fatal(err)
	}
	if _, ok := result[section]; !ok {
		t.Fatalf("missing %s: %s", section, output)
	}
	return result[section]
}
