package paloalto_test

import (
	"strings"
	"testing"
	"time"

	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/traffic"
	"github.com/gatework/firemon/vendors/paloalto"
)

func TestLongestRuleNameAndLogProfile(t *testing.T) {
	t.Parallel()
	name := strings.Repeat("a", 63)
	base := "set zone trust network layer3 ethernet1/2\nset zone dmz network layer3 ethernet1/3\nset address " + name + " ip-netmask 10.0.2.2/32\n"
	_, fw := compileSet(t, base)
	in := design.Intent{Name: name, FromZone: "trust", ToZone: "dmz", LogSetting: "send-to-siem"}
	in.Src, _ = traffic.ParseAddressSet("10.0.0.1")
	in.Dst, _ = traffic.ParseAddressSet("10.0.1.1")
	in.Service, _ = traffic.ParseServiceSet("tcp/443")
	opts := design.Options{Naming: paloalto.Naming(), Capabilities: paloalto.Capabilities()}
	p, err := design.New(fw, opts).Plan(in)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Ready() {
		t.Fatalf("plan: %v %s", p.Unknown, p.VerifyError)
	}
	add, ok := p.Changes[len(p.Changes)-1].(design.AddRule)
	if !ok || add.Rule.ID != name[:61]+"_2" || add.Rule.Log.Forward != in.LogSetting {
		t.Fatalf("rule: %+v", add)
	}
	script, err := paloalto.Renderer{}.Render(p)
	if err != nil {
		t.Fatal(err)
	}
	_, got := compileSet(t, base+strings.Join(script.Commands, "\n")+"\n")
	if err := p.VerifyResult(got, time.Now()); err != nil {
		t.Fatal(err)
	}
}
