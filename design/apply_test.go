package design_test

import (
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
)

func TestChangesDoNotAliasTheirOwner(t *testing.T) {
	t.Parallel()
	r := firemon.SecurityRuleSpec{ID: "r", Services: []string{"https"}, Conditions: []firemon.Condition{firemon.ApplicationCondition("ssl")}}
	p := &design.Plan{Changes: []design.Change{design.AddRule{Rule: r}, design.ExtendRule{RuleID: "r", Field: design.FieldService, Names: []string{"http"}}}}
	cfg := new(firemon.Config)
	if err := design.Apply(cfg, p.Changes[:1]); err != nil {
		t.Fatal(err)
	}
	cfg.Rules[0].Services[0] = "wrong"
	cfg.Rules[0].Conditions[0].Values[0] = "wrong"
	if r.Services[0] != "https" || r.Conditions[0].Values[0] != "ssl" {
		t.Error("applied configuration modified the submitted changes")
	}
	merged := design.Merge(p)
	merged.Changes[0].(design.AddRule).Rule.Services[0] = "other"
	merged.Changes[1].(design.ExtendRule).Names[0] = "other"
	if r.Services[0] == "other" || p.Changes[1].(design.ExtendRule).Names[0] == "other" {
		t.Error("combined changes modified original plan")
	}
}
