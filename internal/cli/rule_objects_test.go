package cli

import (
	"strings"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/design"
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
