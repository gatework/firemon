package access_test

import (
	"slices"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

func TestResolutionSeparatesMembersOnTheSamePort(t *testing.T) {
	t.Parallel()
	for _, order := range [][]string{{"ssl", "api"}, {"api", "ssl"}} {
		r := rule("ssl-only", firemon.ActionPermit, "lan", "wan", "", "", "https")
		r.Conditions = []firemon.Condition{firemon.ApplicationCondition("ssl")}
		cfg := site(r).Config()
		cfg.Applications = firemon.ServiceBook{"ssl": {firemon.PortEntry(6, traffic.Port(443))}, "api": {firemon.PortEntry(6, traffic.Port(443))}}
		cfg.ApplicationGroups = map[string][]string{"secure": order}
		fw, err := firemon.Compile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: fw}}, inventory.Options{})
		if err != nil {
			t.Fatal(err)
		}
		q := analyzerIntent(t).Request(now)
		q.Applications = []string{"secure"}
		rep, err := access.NewAnalyzer(inv).Evaluate(t.Context(), q)
		if err != nil || rep.Verdict != query.VerdictPartial || len(rep.Resolutions) != 2 {
			t.Fatalf("group outcome %s: %v, %+v", rep.Verdict, err, rep.Resolutions)
		}
		got := make(map[string]access.Strategy)
		for _, res := range rep.Resolutions {
			got[res.ApplicationMember] = res.Strategy
			if !slices.Equal(res.Applications, q.Applications) {
				t.Fatalf("lost group in %+v", res)
			}
		}
		if got["ssl"] != access.AlreadySatisfied || got["api"] != access.ChangeNeeded {
			t.Fatalf("unexpected resolution by application: %+v", got)
		}
	}
}
