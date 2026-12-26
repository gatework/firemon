package cli

import (
	"strings"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

func TestPolicyObjectsKeepNamespacesAndUnresolvedReferences(t *testing.T) {
	t.Parallel()
	s := newRuleObjectSet(&design.Plan{Changes: []design.Change{design.AddAddress{Address: firemon.Address{Name: "shared"}}}})
	var out strings.Builder
	p := &printer{w: &out}
	// A missing address in the snapshot and a valid service can share the
	// name of an address that the proposed change creates.
	r := access.RuleDetail{
		Source:   []access.Object{{Name: "shared", Missing: true}},
		Services: []access.Object{{Name: "shared", Values: []string{"tcp/443"}}},
	}
	s.printBefore(p, "", r, false)
	r.Source[0] = access.Object{Name: "shared", Values: []string{"192.0.2.1"}}
	r.Destination = []access.Object{{Name: "parent", Group: true, Members: []access.Object{
		{Name: "empty", Group: true}, {Name: "empty", Group: true, Reference: "previous"}, {Name: "parent", Reference: "cycle"},
	}}}
	s.printBefore(p, "", r, true)
	s.printBefore(p, "", r, true)
	want := "\n引用对象\n  地址 shared = 配置中未定义\n  服务 shared = tcp/443\n" +
		"\n引用对象\n  新增地址 shared = 192.0.2.1\n  地址组 empty = 空\n  地址组 parent = empty、empty、parent（循环引用，无法完整解析）\n"
	if got := out.String(); got != want {
		t.Fatalf("object definitions =\n%s\nwant\n%s", got, want)
	}
}

func TestPolicyReferencesRetainWildcardScope(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		obj      access.Object
		wildcard bool
		want     string
	}{
		{access.Object{Name: "Any", Values: []string{"0.0.0.0/0"}}, true, "Any（0.0.0.0/0）"},
		{access.Object{Name: "Any", Values: []string{"0.0.0.0/0", "::/0"}}, true, "Any（0.0.0.0/0、::/0）"},
		{access.Object{Name: "Any", Values: []string{"any"}}, true, "Any（any）"},
		{access.Object{Name: "Any", Values: []string{"192.0.2.0/24"}}, false, "Any"},
		{access.Object{Values: []string{"application-default"}}, false, "application-default"},
	} {
		if wildcardObject(tc.obj) != tc.wildcard || ruleReferences([]access.Object{tc.obj}, true) != "除 "+tc.want+" 以外" {
			t.Errorf("unexpected wildcard or policy field for %+v", tc.obj)
		}
	}
}

func TestDeviceWorkflowNativeDefinitionsAndDiscardEvidence(t *testing.T) {
	t.Parallel()
	src, _ := traffic.ParseAddressSet("10.0.0.1")
	dst, _ := traffic.ParseAddressSet("192.0.2.8")
	service, _ := traffic.ParseServiceSet("tcp/443")
	packet := traffic.Space{Src: src, Dst: dst, Service: service}
	f := access.ClusterAssessment{Discarded: []query.Discard{
		{PolicyRoute: "drop", Original: packet},
		{PolicyRoute: "maybe", Original: packet, Conditions: []query.Condition{{PolicyRoute: "bypass"}}},
	}}
	for _, id := range []string{"10", "20"} {
		f.Rules = append(f.Rules, access.RuleDetail{
			RuleID: id, RuleNumber: len(f.Rules) + 1, Action: firemon.ActionPermit, ConfigLines: []string{"rule " + id, "exit"},
			NativeObjects: []firemon.ObjectSource{
				{Key: firemon.SourceKey(firemon.SourceAddress, "shared"), Lines: []string{"address shared", "  member common", "exit"}},
				{Key: firemon.SourceKey(firemon.SourceService, "shared"), Lines: []string{"service shared", "  member common", "exit"}},
			},
			ApplicationObjects: []access.Object{{Name: "apps", Group: true, Matched: true, Members: []access.Object{{Name: "ssl", Matched: true, MatchedValues: []string{"ssl"}}, {Name: "ssh"}}}},
		})
		f.Permitted = append(f.Permitted, access.Hit{RuleID: id})
	}
	f.Planned = []access.PlannedRule{{Anchor: &f.Rules[0]}}
	for _, markdown := range []bool{false, true} {
		for _, detail := range []bool{false, true} {
			var out strings.Builder
			p := &printer{w: &out}
			printDeviceWorkflow(p, f, reportView{markdown: markdown, detail: detail, access: true})
			body := out.String()
			for _, once := range []string{"address shared", "service shared", "rule 10", "rule 20", "策略路由 drop 丢弃", "策略路由 maybe 可能丢弃", "策略路由 bypass 不命中"} {
				if strings.Count(body, once) != 1 {
					t.Errorf("want exactly one %q in %s", once, body)
				}
			}
			if strings.Count(body, "  member common") != 2 || strings.Count(body, "exit") != 4 || strings.Count(body, "应用命中：apps → ssl") != 2 || strings.Contains(body, "apps → ssh") || !strings.Contains(body, "10.0.0.1 → 192.0.2.8 tcp/443") {
				t.Fatalf("lost object boundaries or misleading evidence: %s", body)
			}
		}
	}
}
