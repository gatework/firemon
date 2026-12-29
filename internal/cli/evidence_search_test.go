package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/internal/cli"
	"github.com/gatework/firemon/query"
)

const evidenceFirewall = `set deviceconfig system hostname evidence
set zone trust network layer3 ethernet1/1
set zone untrust network layer3 ethernet1/2
set network interface ethernet ethernet1/1 layer3 ip 10.0.0.1/24
set network interface ethernet ethernet1/2 layer3 ip 192.0.2.1/24
set network virtual-router default interface [ ethernet1/1 ethernet1/2 ]
`

func evidenceConfig(t *testing.T, extra string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "evidence.conf")
	if err := os.WriteFile(path, []byte(evidenceFirewall+extra), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSearchRejectsPartialInput(t *testing.T) {
	t.Parallel()
	code, out, diag := run(t, "", "search", "--device-config", hillstoneConf, "--vendor", "hillstone",
		"--src", "10.0.0.19,origin.example", "--dst", "198.51.100.10", "--service", "tcp/443", "--json")
	if code != cli.ExitUsage || !strings.Contains(out+diag, "origin.example") || strings.Contains(out, "verified_change") {
		t.Fatalf("input was shortened: %d %s %s", code, out, diag)
	}
}

func TestSearchRejectsPartialCSVRow(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "tickets.csv")
	body := "bad,\"198.51.100.8,origin.example\",172.16.0.10,tcp/443\ngood,198.51.100.8,172.16.0.10,tcp/443\n"
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, diag := run(t, "", "search", "--device-config", hillstoneConf, "--vendor", "hillstone", "--file", path, "--json")
	var rows []struct {
		Report *struct{ Resolutions []access.Resolution }
		Error  string
	}
	if err := json.Unmarshal(resultJSON(t, "search", out), &rows); err != nil || code != cli.ExitUsage || len(rows) != 2 ||
		rows[0].Report != nil || rows[0].Error == "" || rows[1].Report == nil || len(rows[1].Report.Resolutions) != 1 ||
		rows[1].Report.Resolutions[0].Strategy != access.AlreadySatisfied {
		t.Fatalf("mixed CSV exit %d: %+v %v %s", code, rows, err, diag)
	}
}

func TestSearchResolutionStrategies(t *testing.T) {
	t.Parallel()
	cfg := evidenceConfig(t, `set deviceconfig system timezone UTC
set address client ip-netmask 10.0.0.3
set address server ip-netmask 192.0.2.7
set service ssh-port protocol tcp port 22
set rulebase security rules web from trust
set rulebase security rules web to untrust
set rulebase security rules web source client
set rulebase security rules web destination server
set rulebase security rules web application any
set rulebase security rules web service service-https
set rulebase security rules web action allow
set rulebase security rules deny-ssh from trust
set rulebase security rules deny-ssh to untrust
set rulebase security rules deny-ssh source any
set rulebase security rules deny-ssh destination any
set rulebase security rules deny-ssh application any
set rulebase security rules deny-ssh service ssh-port
set rulebase security rules deny-ssh action deny
`)
	for _, tc := range []struct {
		src, dst, service string
		strategy          access.Strategy
		exit              int
		override          bool
	}{
		{"10.0.0.3", "192.0.2.7", "tcp/443", access.AlreadySatisfied, cli.ExitOK, false},
		{"10.0.0.4", "192.0.2.7", "tcp/443", access.ExtendRule, cli.ExitFindings, false},
		{"10.0.0.4", "192.0.2.8", "tcp/22", access.ReviewNeeded, cli.ExitUndecided, false},
		{"10.0.0.4", "192.0.2.8", "tcp/22", access.NewRule, cli.ExitFindings, true},
	} {
		args := []string{"search", "--device-config", cfg, "--vendor", "paloalto", "--src", tc.src, "--dst", tc.dst, "--service", tc.service, "--json"}
		if tc.override {
			args = append(args, "--override-deny", "--until", "2026-12-06")
		}
		code, out, diag := run(t, "", args...)
		var r struct{ Resolutions []access.Resolution }
		if err := json.Unmarshal(resultJSON(t, "search", out), &r); err != nil || code != tc.exit || len(r.Resolutions) != 1 {
			t.Fatalf("%+v: exit %d resolutions %+v err %v %s", tc, code, r.Resolutions, err, diag)
		}
		s := r.Resolutions[0]
		if s.Strategy != tc.strategy || s.Src != tc.src || s.Dst != tc.dst || s.Service != tc.service ||
			(tc.strategy != access.ReviewNeeded && (s.Device == nil || s.RuleID == "")) {
			t.Errorf("%+v: resolution %+v", tc, s)
		}
	}
}

func TestSearchIncompletePolicyLayer(t *testing.T) {
	t.Parallel()
	const local = `set rulebase security rules local-allow from trust
set rulebase security rules local-allow to untrust
set rulebase security rules local-allow source any
set rulebase security rules local-allow destination any
set rulebase security rules local-allow application any
set rulebase security rules local-allow service service-https
set rulebase security rules local-allow action allow
`
	for _, tc := range []struct{ name, missing string }{
		{"inherited", `set shared pre-rulebase security rules inherited-deny from trust
set shared pre-rulebase security rules inherited-deny to untrust
set shared pre-rulebase security rules inherited-deny action deny
`},
		{"managed local view", "set deviceconfig system panorama-server 203.0.113.2\n"},
		{"managed nested config", "set deviceconfig system panorama local-panorama panorama-server-2 203.0.113.2\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := evidenceConfig(t, local+tc.missing)
			code, out, diag := run(t, "", "search", "--device-config", cfg, "--vendor", "paloalto",
				"--src", "10.0.0.3", "--dst", "192.0.2.7", "--service", "443", "--strict", "--json")
			var r struct {
				Verdict     string
				Disposition access.Disposition
				NeedsReview bool `json:"needs_review"`
			}
			if err := json.Unmarshal(resultJSON(t, "search", out), &r); err != nil || code != cli.ExitUndecided ||
				r.Verdict != query.VerdictIndeterminate.String() || r.Disposition != access.ReviewRequired || !r.NeedsReview {
				t.Fatalf("incomplete policy reached a verdict: %d %+v %v %s", code, r, err, diag)
			}
		})
	}
}

func TestSearchProtectedNetworksOnRoutedHairpin(t *testing.T) {
	t.Parallel()
	for _, route := range []struct{ prefix, networks string }{
		{"198.18.0.0/24", "10.0.0.0/24, 198.18.0.0/24"},
		{"0.0.0.0/0", "10.0.0.0/24"},
	} {
		t.Run(route.prefix, func(t *testing.T) {
			t.Parallel()
			cfg := evidenceConfig(t, `set network virtual-router default routing-table ip static-route rear destination `+route.prefix+`
set network virtual-router default routing-table ip static-route rear nexthop ip-address 10.0.0.254
set network virtual-router default routing-table ip static-route rear interface ethernet1/1
set rulebase default-security-rules rules intrazone-default action deny
`)
			topology := filepath.Join(t.TempDir(), "topology.yml")
			if err := os.WriteFile(topology, []byte(`firewalls:
  - name: evidence
    zones:
      - {zone: trust, protected: true, networks: [`+route.networks+`]}
`), 0600); err != nil {
				t.Fatal(err)
			}
			code, out, diag := run(t, "", "search", "--device-config", cfg, "--vendor", "paloalto", "--topology", topology,
				"--src", "10.0.0.3", "--dst", "198.18.0.7", "--service", "443", "--no-design", "--json")
			var r struct {
				Verdict string
				Inside  []json.RawMessage
			}
			if err := json.Unmarshal(resultJSON(t, "search", out), &r); err != nil || code != cli.ExitFindings ||
				r.Verdict != query.VerdictDenied.String() || len(r.Inside) != 0 {
				t.Fatalf("routed flow lacked its policy verdict: %d %+v %v %s", code, r, err, diag)
			}
		})
	}
}

func TestSearchDoesNotOverrideUnknownIdentity(t *testing.T) {
	t.Parallel()
	cfg := evidenceConfig(t, `set rulebase security rules restricted-access from trust
set rulebase security rules restricted-access to untrust
set rulebase security rules restricted-access source any
set rulebase security rules restricted-access destination any
set rulebase security rules restricted-access application any
set rulebase security rules restricted-access service any
set rulebase security rules restricted-access source-user [ restricted ]
set rulebase security rules restricted-access action deny
`)
	for _, flags := range [][]string{nil, {"--strict"}, {"--override-deny"}} {
		args := []string{"search", "--device-config", cfg, "--vendor", "paloalto",
			"--src", "10.0.0.3", "--dst", "192.0.2.7", "--service", "443", "--json"}
		code, out, diag := run(t, "", append(args, flags...)...)
		var r struct {
			Disposition access.Disposition
		}
		if err := json.Unmarshal(resultJSON(t, "search", out), &r); err != nil || code != cli.ExitUndecided ||
			r.Disposition != access.ReviewRequired || strings.Contains(out, "before restricted-access") {
			t.Errorf("%v: unknown identity approved: %d %+v %v %s", flags, code, r, err, diag)
		}
	}
}

func TestExplainSearchLocalAndModePreserving(t *testing.T) {
	t.Parallel()
	cfg := evidenceConfig(t, `set rulebase security rules ops from trust
set rulebase security rules ops to untrust
set rulebase security rules ops source any
set rulebase security rules ops destination any
set rulebase security rules ops application any
set rulebase security rules ops service any
set rulebase security rules ops source-user [ ops ]
set rulebase security rules ops action allow
`)
	base := []string{"search", "--device-config", cfg, "--vendor", "paloalto", "--src", "10.0.0.3", "--dst", "192.0.2.7", "--service", "443", "--json", "--no-design"}
	for _, mode := range [][]string{nil, {"--strict"}} {
		args := slices.Concat(base, mode)
		before, plain, _ := run(t, "", args...)
		code, out, diag := run(t, "", append(args, "--explain")...)
		if code != before || strings.Contains(plain, "decision_details") {
			t.Fatalf("explain changed status %d => %d %s", before, code, diag)
		}
		var doc struct {
			Details []struct {
				Traffic  string
				Outcome  string
				Premises []json.RawMessage
				Possible []json.RawMessage
			} `json:"decision_details"`
		}
		if err := json.Unmarshal(resultJSON(t, "search", out), &doc); err != nil || len(doc.Details) != 1 {
			t.Fatalf("explain output %s %v", out, err)
		}
		d := doc.Details[0]
		if !strings.Contains(d.Traffic, "192.0.2.7") || len(mode) == 0 && (len(d.Premises) == 0 || d.Outcome != "default-deny") || len(mode) > 0 && (len(d.Possible) == 0 || d.Outcome != "unknown") {
			t.Fatalf("%v: %+v", mode, d)
		}
	}
	for _, flag := range []string{"--live", "--resolve", "--plan-out=invalid", "--cloud-target=cloud"} {
		code, _, _ := run(t, "", append(base, "--explain", flag)...)
		if code != 2 {
			t.Errorf("accepted %s, exit %d", flag, code)
		}
	}
}
