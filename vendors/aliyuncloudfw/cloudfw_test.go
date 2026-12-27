package aliyuncloudfw_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	cloud "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

func baseline() cloud.Snapshot {
	return cloud.Snapshot{
		Target:   cloud.Target{ID: "edge", AccountID: "123", Region: "cn-hangzhou", Boundary: "internet", Direction: "out", IPVersion: "4"},
		Complete: true, Protected: true, EngineMode: "loose", Protection: []cloud.Protection{{Address: "192.0.2.7", Region: "cn-hangzhou", Status: "open"}},
		Rules: []cloud.Rule{{UUID: "baseline-deny", Order: 1, Description: "isolation", Source: "0.0.0.0/0", SourceType: "net", Destination: "0.0.0.0/0", DestinationType: "net", Proto: "ANY", DestPort: "0/65535", DestPortType: "port", Release: "true", Applications: []string{"ANY"}, Action: "drop"}},
	}
}
func web() cloud.Intent {
	return cloud.Intent{OverrideDeny: true, Source: "192.0.2.7", Destination: "198.51.100.10", Service: "443", Action: "accept", Description: "INC 12: API \"edge\""}
}

func TestVirtualWorkOrder(t *testing.T) {
	s := baseline()
	i := web()
	script, err := cloud.Design(s, i)
	if err != nil {
		t.Fatal(err)
	}
	text, err := cloud.RenderScript(script)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`create policy as rule1 before uuid "baseline-deny"`, "source cidr 192.0.2.7/32", "service tcp 443", "action accept", "enabled yes", "schedule permanent"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in\n%s", want, text)
		}
	}
	parsed, err := cloud.ParseScript(text)
	if err != nil {
		t.Fatal(err)
	}
	if err := cloud.Verify(s, parsed, i); err != nil {
		t.Fatal(err)
	}
	after, inverse, err := cloud.Simulate(s, parsed)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Rules) != 1 || s.Rules[0].Order != 1 {
		t.Fatal("baseline mutated")
	}
	for _, item := range []struct{ src, dst, svc, verdict string }{{"192.0.2.7", "198.51.100.10", "443", "allowed"}, {"192.0.2.7", "198.51.100.10", "444", "denied"}, {"192.0.2.7", "198.51.100.11", "443", "denied"}, {"192.0.2.8", "198.51.100.10", "443", "indeterminate"}} {
		d, err := cloud.Query(after, cloud.Intent{Source: item.src, Destination: item.dst, Service: item.svc})
		if err != nil || d.Verdict != item.verdict {
			t.Fatal(item, d, err)
		}
	}
	undo, err := cloud.RenderScript(inverse)
	if err != nil || !strings.Contains(undo, "delete policy ref rule1") {
		t.Fatal(undo, err)
	}
	restored, _, err := cloud.Simulate(after, inverse)
	if err != nil {
		t.Fatal(err)
	}
	equal, err := cloud.Matches(s, restored, nil)
	if err != nil || !equal {
		t.Fatal(equal, err)
	}
	actual := after
	actual.Rules = slices.Clone(after.Rules)
	actual.Rules[0].UUID = "provider-id"
	actual.Rules[0].HitTimes = 17
	actual.Rules[0].DestPort = "443"
	actual.Rules[0].RepeatType = ""
	actual.Rules[0].Raw = json.RawMessage(`{"HitTimes":17}`)
	actual.ObservedAt = time.Now()
	equal, err = cloud.Matches(after, actual, map[string]string{"rule1": "provider-id"})
	if err != nil || !equal {
		t.Fatal(equal, err)
	}
	actual.Rules[0].Action = "log"
	equal, err = cloud.Matches(after, actual, map[string]string{"rule1": "provider-id"})
	if err != nil || equal {
		t.Fatal("monitor action drift", equal, err)
	}
	for _, bad := range []string{strings.Replace(text, "service tcp 443", "service tcp 1-65535", 1), strings.Replace(text, "cidr 198.51.100.10/32", "cidr 0.0.0.0/0", 1), strings.Replace(text, `region "cn-hangzhou"`, `region "eu-west-1"`, 1)} {
		edited, e := cloud.ParseScript(bad)
		if e == nil {
			e = cloud.Verify(s, edited, i)
		}
		if e == nil {
			t.Fatal("unauthorized edit", bad)
		}
	}
	for _, bad := range []string{strings.Replace(text, "action accept", "action accept\n  action drop", 1), strings.Replace(text, "service tcp 443", "exec reboot", 1), strings.TrimSuffix(text, "end\n"), strings.Replace(text, "service tcp 443", "service", 1)} {
		if _, e := cloud.ParseScript(bad); e == nil {
			t.Fatal("invalid script accepted", bad)
		}
	}
}

func TestConservativeFirstMatch(t *testing.T) {
	for _, tc := range []struct {
		name     string
		change   func(*cloud.Snapshot)
		want     string
		possible bool
	}{
		{"explicit deny", func(*cloud.Snapshot) {}, "denied", false},
		{"monitor", func(s *cloud.Snapshot) { s.Rules[0].Action = "log" }, "allowed", false},
		{"unknown release", func(s *cloud.Snapshot) { s.Rules[0].Release = "?" }, "indeterminate", true},
		{"unknown action", func(s *cloud.Snapshot) { s.Rules[0].Action = "future" }, "indeterminate", true},
		{"missing app", func(s *cloud.Snapshot) { s.Rules[0].Applications = nil }, "indeterminate", true},
		{"app loose", func(s *cloud.Snapshot) { s.Rules[0].Applications = []string{"HTTPS"} }, "indeterminate", true},
		{"app strict", func(s *cloud.Snapshot) { s.EngineMode = "strict"; s.Rules[0].Applications = []string{"HTTPS"} }, "indeterminate", true},
		{"dynamic group", func(s *cloud.Snapshot) {
			s.Rules[0].SourceType, s.Rules[0].Source = "group", "assets"
			s.Books = []cloud.Book{{Name: "assets", UUID: "b", Type: "ip", Dynamic: true}}
		}, "indeterminate", true},
		{"unobserved group", func(s *cloud.Snapshot) { s.Rules[0].SourceType, s.Rules[0].Source = "group", "missing" }, "indeterminate", true},
		{"dynamic schedule", func(s *cloud.Snapshot) { s.Rules[0].RepeatType = "Weekly" }, "indeterminate", true},
		{"unresolved SNI", func(s *cloud.Snapshot) { s.Rules[0].Destination, s.Rules[0].DestinationType = "host.example", "domain" }, "indeterminate", true},
		{"unprotected", func(s *cloud.Snapshot) { s.Protection[0].Status = "closed" }, "indeterminate", false},
		{"aggregate is not an EIP", func(s *cloud.Snapshot) { s.Protection[0].Address = "0.0.0.0/0" }, "indeterminate", false},
		{"missing asset region", func(s *cloud.Snapshot) { s.Protection[0].Region = "" }, "indeterminate", false},
		{"explicit EIP host prefix", func(s *cloud.Snapshot) { s.Protection[0].Address = "192.0.2.7/32" }, "denied", false},
		{"missing page", func(s *cloud.Snapshot) { s.Complete = false }, "indeterminate", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := baseline()
			tc.change(&s)
			d, err := cloud.Query(s, web())
			if err != nil || d.Verdict != tc.want || tc.possible != slices.Contains(d.Possible, "baseline-deny") {
				t.Fatal(d, err)
			}
		})
	}
	s := baseline()
	s.Rules[0].Release = "false"
	i := web()
	d, err := cloud.Query(s, i)
	if err != nil || !d.Default || d.Verdict != "allowed" {
		t.Fatal(d, err)
	}
	empty, err := cloud.Design(s, i)
	if err != nil || len(empty.Operations) != 0 {
		t.Fatal(empty, err)
	}
	i.RequireExplicit = true
	change, err := cloud.Design(s, i)
	if err != nil || len(change.Operations) != 1 || change.Operations[0].Before != "" {
		t.Fatal(change, err)
	}
}

func TestGroupedSelectorsAndOrdering(t *testing.T) {
	s := baseline()
	s.Books = []cloud.Book{{UUID: "srcs", Name: "Office CIDR", Type: "ip", Members: []string{"192.0.2.0/24"}}, {UUID: "ports", Name: "web", Type: "port", Members: []string{"443/443", "8080/8081"}}}
	r := s.Rules[0]
	r.UUID, r.Order, r.Action = "allow-web", 1, "accept"
	r.Source, r.SourceType = "Office CIDR", "group"
	r.Proto, r.DestPort, r.DestPortType, r.DestPortGroup = "TCP", "", "group", "web"
	s.Rules[0].Order = 2
	s.Rules = append(s.Rules, r)
	d, err := cloud.Query(s, web())
	if err != nil || d.Verdict != "allowed" || !slices.Equal(d.Matches, []string{"allow-web"}) {
		t.Fatal(d, err)
	}
	i := web()
	i.Service = "tcp/443-444"
	d, err = cloud.Query(s, i)
	if err != nil || d.Verdict != "partial" || !slices.Equal(d.Matches, []string{"allow-web", "baseline-deny"}) {
		t.Fatal(d, err)
	}
	s.Rules[0].Order = 1
	if _, err = cloud.Query(s, web()); err == nil {
		t.Fatal("ambiguous priority accepted")
	}
}

func TestTypedBookAndMoveProof(t *testing.T) {
	s := baseline()
	i := web()
	script, err := cloud.Design(s, i)
	if err != nil {
		t.Fatal(err)
	}
	rule := *script.Operations[0].Rule
	rule.Source, rule.SourceType = "Office", "group"
	script.Operations[0].Rule = &rule
	add := cloud.Operation{Verb: "create", Kind: "book", Ref: "office", Book: &cloud.Book{Name: "Office", Description: "INC 12", Type: "ip", Members: []string{"192.0.2.7/32"}}}
	script.Operations = slices.Insert(script.Operations, 0, add)
	if err := cloud.Verify(s, script, i); err != nil {
		t.Fatal(err)
	}
	next, inv, err := cloud.Simulate(s, script)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Operations) != 2 || inv.Operations[0].UUID != "$rule1" || inv.Operations[1].UUID != "$office" {
		t.Fatal(inv)
	}
	narrow := next.Rules[0]
	narrow.UUID = "narrow"
	narrow.Order = 2
	narrow.SourceType = "net"
	narrow.Source = "192.0.2.7/32"
	s.Rules = append(s.Rules, narrow)
	move := cloud.Script{Target: s.Target, Operations: []cloud.Operation{{Verb: "move", Kind: "policy", UUID: "narrow", Before: "baseline-deny"}}}
	if err := cloud.Verify(s, move, i); err != nil {
		t.Fatal(err)
	}
	moved, inverse, err := cloud.Simulate(s, move)
	if err != nil {
		t.Fatal(err)
	}
	restored, _, err := cloud.Simulate(moved, inverse)
	if err != nil {
		t.Fatal(err)
	}
	eq, err := cloud.Matches(s, restored, nil)
	if err != nil || !eq {
		t.Fatal(eq, err)
	}
	move.Operations[0].UUID = "baseline-deny"
	move.Operations[0].Before = ""
	if err := cloud.Verify(s, move, i); err == nil {
		t.Fatal("move of broad deny affects unrelated traffic")
	}
}

func FuzzScript(f *testing.F) {
	plan, err := cloud.Design(baseline(), web())
	if err != nil {
		f.Fatal(err)
	}
	script, err := cloud.RenderScript(plan)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(script)
	f.Add(strings.Replace(script, "service tcp 443", "service tcp group \"Office web\"", 1))
	f.Add(strings.Replace(script, "create policy as rule1", "move policy uuid \"r1\"", 1))
	f.Add("firemon-cloudfw 1\n")
	f.Fuzz(func(t *testing.T, input string) {
		parsed, err := cloud.ParseScript(input)
		if err != nil {
			return
		}
		canonical, err := cloud.RenderScript(parsed)
		if err != nil {
			t.Fatal(err)
		}
		replay, err := cloud.ParseScript(canonical)
		if err != nil {
			t.Fatal(err)
		}
		second, err := cloud.RenderScript(replay)
		if err != nil || canonical != second {
			t.Fatal("script re-render changed", err)
		}
	})
}

func TestExplicitDropRequiresOverride(t *testing.T) {
	s, i := baseline(), web()
	approved, err := cloud.Design(s, i)
	if err != nil {
		t.Fatal(err)
	}
	i.OverrideDeny = false
	if _, err := cloud.Design(s, i); err == nil || !strings.Contains(err.Error(), "baseline-deny") {
		t.Fatalf("missing explicit deny conflict: %v", err)
	}
	if err := cloud.Verify(s, approved, i); err == nil {
		t.Fatal("edited script bypassed deny without approval")
	}
}

func TestIntentPortList(t *testing.T) {
	s := baseline()
	s.Rules[0].Proto, s.Rules[0].DestPort = "TCP", "80/80"
	for _, tc := range []struct{ service, want string }{
		{"80", "denied"}, {"80,53", "partial"}, {"80,443", "partial"},
		{"tcp/53, 80", "partial"}, {"ip/80", "allowed"}, {" any ", "partial"},
	} {
		i := web()
		i.Service = tc.service
		got, err := cloud.Query(s, i)
		if err != nil || got.Verdict != tc.want {
			t.Errorf("service %q: want %q, got %+v, err=%v", tc.service, tc.want, got, err)
		}
	}
}

func TestAnyProtocolChecksWholePortBook(t *testing.T) {
	for _, ports := range [][]string{{"0/65535", "broken"}, {"broken", "0/65535"}} {
		s := baseline()
		s.Rules[0].DestPort, s.Rules[0].DestPortType, s.Rules[0].DestPortGroup = "", "group", "ports"
		s.Rules[0].Action = "accept"
		s.Books = []cloud.Book{{UUID: "p1", Name: "ports", Type: "port", Members: ports}}
		d, err := cloud.Query(s, web())
		if err != nil || d.Verdict != "indeterminate" {
			t.Errorf("book %v: decision %+v, err=%v", ports, d, err)
		}
	}
}

func TestBoundaryProtectionIdentity(t *testing.T) {
	for _, tc := range []struct {
		name, boundary, resource string
		protection               []cloud.Protection
		want                     string
	}{
		{"other VPC", "vpc", "vfw-one", []cloud.Protection{{ResourceID: "vfw-two", Status: "opened"}}, "indeterminate"},
		{"contradictory VPC", "vpc", "vfw-one", []cloud.Protection{{ResourceID: "vfw-one", Status: "opened"}, {ResourceID: "vfw-one", Status: "closed"}}, "indeterminate"},
		{"transit rule alone", "vpc", "vfw-tr-one", []cloud.Protection{{ResourceID: "route-one", Status: "opened"}}, "indeterminate"},
		{"CEN with distinct firewall", "vpc", "cen-one", []cloud.Protection{{ParentID: "cen-one", ResourceID: "vfw-two", Status: "opened"}}, "allowed"},
		{"CEN orphan route", "vpc", "cen-one", []cloud.Protection{{ParentID: "vfw-tr-one", ResourceID: "p1", Status: "opened"}}, "indeterminate"},
		{"unbound CEN", "vpc", "cen-one", []cloud.Protection{{ResourceID: "vfw-two", Status: "opened"}}, "indeterminate"},
		{"CEN transit", "vpc", "cen-one", []cloud.Protection{{ParentID: "cen-one", ResourceID: "vfw-tr-one", Status: "opened"}, {ParentID: "vfw-tr-one", ResourceID: "p1", Status: "opened"}, {ParentID: "vfw-tr-one", ResourceID: "p2", Status: "closed"}}, "allowed"},
		{"transit missing routes", "vpc", "vfw-tr-one", []cloud.Protection{{ResourceID: "vfw-tr-one", Status: "opened"}}, "indeterminate"},
		{"transit enabled", "vpc", "vfw-tr-one", []cloud.Protection{{ResourceID: "vfw-tr-one", Status: "opened"}, {ParentID: "vfw-tr-one", ResourceID: "p1", Status: "opened"}}, "allowed"},
		{"wrong gateway", "nat", "ngw-one", []cloud.Protection{{ParentID: "ngw-two", ResourceID: "proxy-1", Status: "normal"}}, "indeterminate"},
		{"two proxies", "nat", "ngw-one", []cloud.Protection{{ParentID: "ngw-one", ResourceID: "proxy-1", Status: "normal"}, {ParentID: "ngw-one", ResourceID: "proxy-2", Status: "normal"}}, "indeterminate"},
		{"proxy and SNAT", "nat", "ngw-one", []cloud.Protection{{ParentID: "ngw-one", ResourceID: "proxy-1", Status: "normal"}, {ParentID: "ngw-one", ResourceID: "proxy-1", Status: "normal", Address: "192.0.2.0/24"}}, "allowed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := baseline()
			s.Target.Boundary, s.Target.ResourceID, s.Rules = tc.boundary, tc.resource, nil
			if tc.boundary == "vpc" {
				s.Target.Direction = "both"
			}
			s.Protection = tc.protection
			for i := range s.Protection {
				s.Protection[i].Region = s.Target.Region
			}
			d, err := cloud.Query(s, web())
			if err != nil || d.Verdict != tc.want {
				t.Fatalf("want %s: got %+v err=%v", tc.want, d, err)
			}
		})
	}
}

func TestIntentInheritsProtocolLikeOperatorInput(t *testing.T) {
	s := baseline()
	s.Rules[0].Proto, s.Rules[0].DestPort = "UDP", "67/67"
	i := web()
	i.Service = "udp/53,67"
	if d, err := cloud.Query(s, i); err != nil || d.Verdict != "partial" {
		t.Errorf("UDP/67 deny lost: %+v, %v", d, err)
	}
	for _, service := range []string{"tcp,80", "tcp/0", "53,,80"} {
		i.Service = service
		if _, err := cloud.Query(s, i); err == nil {
			t.Errorf("ambiguous service %q accepted", service)
		}
	}
}
