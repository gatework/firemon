package converge_test

import (
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/converge"
)

func TestCleanupPreservesUnresolvedApplicationDecisions(t *testing.T) {
	t.Parallel()
	cfg := &firemon.Config{Vendor: firemon.VendorPaloAlto, Rules: []firemon.SecurityRuleSpec{
		{ID: "allow-ssh", Action: firemon.ActionPermit, Conditions: []firemon.Condition{firemon.ApplicationCondition("ssh")}},
		{ID: "allow-ssl", Action: firemon.ActionPermit, Conditions: []firemon.Condition{firemon.ApplicationCondition("ssl")}},
		{ID: "deny", Action: firemon.ActionDeny},
	}}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	rep := converge.Report{Baseline: fw.Fingerprint(), Findings: []converge.Finding{{
		ID: "redundant:allow-ssh", Category: converge.CategoryRedundant, Tier: converge.TierSafe, Rules: []string{"allow-ssh"},
	}}}
	p, err := converge.Plan(fw, rep, converge.Selection{}, converge.PlanOptions{})
	if err == nil && p.Verified {
		t.Fatal("removing the SSH exception changed the policy while both fallback outcomes stayed unknown")
	}
}

func TestCleanupChecksInterfaceZonesMissingFromZoneDeclarations(t *testing.T) {
	t.Parallel()
	cfg := &firemon.Config{Vendor: firemon.VendorPaloAlto,
		Zones:      []firemon.Zone{{Name: "inside"}},
		Interfaces: []firemon.Interface{{Name: "e1", Zone: "inside"}, {Name: "e2", Zone: "outside"}},
		Rules: []firemon.SecurityRuleSpec{
			{ID: "allow", Action: firemon.ActionPermit, Scope: firemon.ZoneScopeInter},
			{ID: "deny", Action: firemon.ActionDeny},
		},
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	rep := converge.Report{Baseline: fw.Fingerprint(), Findings: []converge.Finding{{ID: "redundant:allow", Category: converge.CategoryRedundant, Tier: converge.TierSafe, Rules: []string{"allow"}}}}
	p, err := converge.Plan(fw, rep, converge.Selection{}, converge.PlanOptions{})
	if err == nil && p.Verified {
		t.Fatal("accepted cleanup that removes the only permit between two interface zones")
	}
}
