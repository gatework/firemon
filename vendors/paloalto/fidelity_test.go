package paloalto_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/traffic"
	"github.com/gatework/firemon/vendors/paloalto"
)

func TestServicePortAttributes(t *testing.T) {
	t.Parallel()
	const prefix = "set service scoped protocol tcp "
	src, dst := "source-port 3010,4010", "port 443,8443"
	var want traffic.ServiceSet
	for _, s := range []uint16{3010, 4010} {
		for _, d := range []uint16{443, 8443} {
			want = want.Union(traffic.NewService(traffic.ProtocolTCP, traffic.Port(s), traffic.Port(d)))
		}
	}
	for _, text := range []string{prefix + dst + "\n" + prefix + src, prefix + src + "\n" + prefix + dst, prefix + dst + " " + src} {
		cfg, fw := compileSet(t, text)
		got, ok := fw.Service("scoped")
		if !ok || !got.Equal(want) {
			t.Errorf("service ports: got %s, want %s", got, want)
			continue
		}
		script, err := (paloalto.Renderer{}).Render(&design.Plan{Changes: []design.Change{design.AddService{Service: cfg.Services[0]}}})
		if err != nil {
			t.Fatal(err)
		}
		_, back := compileSet(t, strings.Join(script.Commands, "\n"))
		if got, ok = back.Service("scoped"); !ok || !got.Equal(want) {
			t.Fatalf("rendered service ports: %s", got)
		}
	}
	_, broken := compileSet(t, prefix+dst+"\n"+prefix+"source-port invalid")
	if set, exact := broken.Service("scoped"); exact || !set.IsEmpty() {
		t.Fatalf("malformed source restriction contributed certain traffic: %s", set)
	}
	_, shadowed := compileSet(t, "set shared service scoped protocol tcp source-port 12\n"+prefix+dst+"\nset shared service scoped protocol tcp port 12")
	got, exact := shadowed.Service("scoped")
	unrestricted, _ := traffic.ParseServiceSet("tcp/443,tcp/8443")
	if !exact || !got.Equal(unrestricted) {
		t.Fatalf("local service inherited a shared port restriction: %s", got)
	}
	// Two disjoint tuples cannot be written as two independent port lists.
	entries := []firemon.ServiceEntry{
		{Protocol: traffic.ProtocolTCP, Src: traffic.Port(3010), Dst: traffic.Port(443)},
		{Protocol: traffic.ProtocolTCP, Src: traffic.Port(4010), Dst: traffic.Port(8443)},
	}
	_, err := (paloalto.Renderer{}).Render(&design.Plan{Changes: []design.Change{design.AddService{Service: firemon.Service{Name: "pairs", Entries: entries}}}})
	if err == nil {
		t.Fatal("rendered unauthorised source and destination port combinations")
	}
}

const fidelityBase = `set zone trust network layer3 ethernet1/2
set zone untrust network layer3 ethernet1/1
`

const fidelityItems = `set address web ip-netmask 192.0.2.0/24
set address web-range ip-range 198.51.100.10-198.51.100.20
set address api fqdn api.example.com
set address-group web-farm static [ web web-range ]
set address-group web-farm tag [ lab "web team" ]
set address-group web-farm description "application servers"
set address-group tagged dynamic filter 'prod'
set service tcp-8080 protocol tcp port 8080-8081 source-port 1024-65535
set service-group web-ports members [ tcp-8080 service-https ]
set schedule window schedule-type non-recurring [ 2026/01/01@00:00-2027/12/31@23:59 ]
set schedule office schedule-type recurring weekly monday [ 08:00-17:59 ]
set schedule office schedule-type recurring weekly tuesday [ 08:00-17:59 ]
set rulebase security rules rich from trust
set rulebase security rules rich to untrust
set rulebase security rules rich source [ web-farm 10.0.0.0/8 10.1.1.1-10.1.1.9 ]
set rulebase security rules rich destination api
set rulebase security rules rich application [ ssl web-browsing ]
set rulebase security rules rich service [ web-ports application-default ]
set rulebase security rules rich action allow
set rulebase security rules rich negate-destination yes
set rulebase security rules rich rule-type interzone
set rulebase security rules rich description "ticket 42"
set rulebase security rules rich schedule office
set rulebase security rules rich group-tag web
set rulebase security rules rich tag [ lab "web team" ]
set rulebase security rules rich log-end yes
set rulebase security rules rich disabled yes
set rulebase security rules last from any
set rulebase security rules last to any
set rulebase security rules last source any
set rulebase security rules last destination any
set rulebase security rules last application any
set rulebase security rules last service any
set rulebase security rules last action deny
`

func TestRender_RollbackRestoresEveryAttribute(t *testing.T) {
	t.Parallel()
	orig, _ := compileSet(t, fidelityBase+fidelityItems)
	var changes []design.Change
	for i, r := range orig.Rules {
		next := ""
		if i+1 < len(orig.Rules) {
			next = orig.Rules[i+1].ID
		}
		changes = append(changes, design.DeleteRule{Rule: r, Next: next})
	}
	for _, g := range orig.AddressGroups {
		changes = append(changes, design.DeleteAddressGroup{Group: g})
	}
	for _, a := range orig.Addresses {
		if !a.Predefined {
			changes = append(changes, design.DeleteAddress{Address: a})
		}
	}
	for _, g := range orig.ServiceGroups {
		changes = append(changes, design.DeleteServiceGroup{Group: g})
	}
	for _, s := range orig.Services {
		if !s.Predefined {
			changes = append(changes, design.DeleteService{Service: s})
		}
	}
	for _, s := range orig.Schedules {
		changes = append(changes, design.DeleteSchedule{Schedule: s})
	}
	script, err := paloalto.Renderer{}.Render(&design.Plan{Kind: design.PlanKindCleanup, Changes: changes})
	if err != nil {
		t.Fatal(err)
	}
	// A readback lists rules in order: apply the moves the rollback asks for.
	restored, _ := compileSet(t, fidelityBase+strings.Join(setLines(script.Rollback), "\n")+"\n")
	applyMoves(restored, script.Rollback)
	sortByName(orig)
	sortByName(restored)
	for _, pair := range [][2]any{
		{orig.Rules, restored.Rules}, {orig.Addresses, restored.Addresses}, {orig.AddressGroups, restored.AddressGroups},
		{orig.Services, restored.Services}, {orig.ServiceGroups, restored.ServiceGroups}, {orig.Schedules, restored.Schedules},
	} {
		if !equalJSON(t, pair[0], pair[1]) {
			a, _ := json.Marshal(pair[0])
			b, _ := json.Marshal(pair[1])
			t.Errorf("rollback differs:\n%s\n%s", a, b)
		}
	}
}

func setLines(cmds []string) []string {
	return slices.DeleteFunc(slices.Clone(cmds), func(c string) bool { return !strings.HasPrefix(c, "set ") })
}

// applyMoves performs "move rulebase security rules X before Y".
func applyMoves(cfg *firemon.Config, cmds []string) {
	for _, c := range cmds {
		f := strings.Fields(c)
		if len(f) != 7 || f[0] != "move" || f[2] != "security" || f[5] != "before" {
			continue
		}
		i := slices.IndexFunc(cfg.Rules, func(r firemon.SecurityRuleSpec) bool { return r.ID == f[4] })
		r := cfg.Rules[i]
		cfg.Rules = slices.Delete(cfg.Rules, i, i+1)
		j := slices.IndexFunc(cfg.Rules, func(r firemon.SecurityRuleSpec) bool { return r.ID == f[6] })
		cfg.Rules = slices.Insert(cfg.Rules, j, r)
	}
}

func sortByName(c *firemon.Config) {
	slices.SortFunc(c.Addresses, func(a, b firemon.Address) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(c.AddressGroups, func(a, b firemon.AddressGroup) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(c.Services, func(a, b firemon.Service) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(c.ServiceGroups, func(a, b firemon.ServiceGroup) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(c.Schedules, func(a, b firemon.Schedule) int { return strings.Compare(a.Name, b.Name) })
}

func TestNativeTagsAffectIdentity(t *testing.T) {
	t.Parallel()
	const input = `set address server ip-netmask 192.0.2.2
set shared address server ip-netmask 192.0.2.10
set shared address server tag red
set rulebase security rules permit action allow
set rulebase security rules permit tag [ "web team" lab ]
set rulebase nat rules mapping source server
set rulebase nat rules mapping tag [ "web team" lab ]
set rulebase nat rules mapping group-tag service
`
	cfg, fw := compileSet(t, input)
	if !slices.Equal(cfg.Declarations.Shared[0].Tags, []string{"red"}) || !slices.Equal(cfg.NATRules[0].Tags, []string{"lab", "web team"}) || cfg.NATRules[0].Group != "service" || !slices.Equal(cfg.Rules[0].Tags, cfg.NATRules[0].Tags) {
		t.Fatal("metadata unavailable")
	}
	for _, line := range []string{"server tag red", "permit tag", "mapping tag", "mapping group-tag service"} {
		_, changed := compileSet(t, strings.Replace(input, line, line+" changed", 1))
		if fw.Fingerprint() == changed.Fingerprint() {
			t.Fatalf("change to %q was ignored", line)
		}
	}
	_, same := compileSet(t, strings.ReplaceAll(input, `[ "web team" lab ]`, `[ lab "web team" lab ]`))
	if fw.Fingerprint() != same.Fingerprint() {
		t.Fatal("equivalent tag sets changed fingerprint")
	}
	script, err := (paloalto.Renderer{}).Render(&design.Plan{Changes: []design.Change{design.AddNAT{Rule: cfg.NATRules[0]}}})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := compileSet(t, strings.Join(script.Commands, "\n"))
	if !slices.Equal(cfg.NATRules[0].Tags, got.NATRules[0].Tags) || cfg.NATRules[0].Group != got.NATRules[0].Group {
		t.Fatal("NAT tags lost on readback")
	}
}

func TestUnrestorableRuleMetadata(t *testing.T) {
	t.Parallel()
	cfg, _ := compileSet(t, `set rulebase security rules lab action allow
set rulebase security rules lab disabled yes
set rulebase security rules lab description "first
second"`)
	if !cfg.Rules[0].HasUnrenderedAttributes() {
		t.Fatal("unrestorable metadata lost")
	}
	p := &design.Plan{Changes: []design.Change{design.DeleteRule{Rule: cfg.Rules[0]}}}
	if _, err := (paloalto.Renderer{}).Render(p); err == nil {
		t.Fatal("metadata loss on cleanup was accepted")
	}
}
