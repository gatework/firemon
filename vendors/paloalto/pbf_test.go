package paloalto_test

import (
	"strings"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
	"github.com/gatework/firemon/vendors/hillstone"
	"github.com/gatework/firemon/vendors/paloalto"
)

const pbfStart = forwardingLab + `set rulebase pbf rules first from zone trust
set rulebase pbf rules first source 10.0.0.2
set rulebase pbf rules first destination 172.16.0.10
set rulebase pbf rules first service any
set rulebase security rules pass to dmz
set rulebase security rules pass action allow
set rulebase security rules fallback action deny
`

func TestPBFOrderedActions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		action string
		want   query.Verdict
	}{
		{"discard", query.VerdictDenied},
		{"no-pbf", query.VerdictAllowed},
		{"forward egress-interface ethernet1/1", query.VerdictAllowed},
		{"unrecognized", query.VerdictIndeterminate},
	} {
		t.Run(tc.action, func(t *testing.T) {
			t.Parallel()
			cfg, fw := compileSet(t, pbfStart+"set rulebase pbf rules first action "+tc.action+`
set rulebase pbf rules second from zone trust
set rulebase pbf rules second action discard
`)
			req := labRequest()
			got := queryLab(t, query.New(fw, query.Options{}), req, tc.want)
			switch tc.action {
			case "discard":
				if len(got.Paths) != 0 || len(got.Discarded) != 1 || got.Discarded[0].PolicyRoute != "first/pbf" || !got.Discarded[0].Original.Equal(req.Space()) || !got.Unrouted.Equal(req.Dst) {
					t.Fatalf("discard evidence: %+v", got)
				}
			case "no-pbf":
				if len(got.Paths) != 1 || got.Paths[0].BypassPolicyRoute != "first/pbf" || got.Paths[0].PolicyRoute != "" || len(got.Discarded) != 0 {
					t.Fatalf("no-pbf failed to stop at the first match: %+v", got)
				}
			case "unrecognized":
				if len(got.ConfigurationGaps) == 0 {
					t.Fatal("missing unsupported action diagnostic")
				}
				return
			default:
				if len(got.Paths) != 1 || got.Paths[0].PolicyRoute != "first/pbf" {
					t.Fatalf("forward: %+v", got)
				}
			}
			plan := &design.Plan{Changes: []design.Change{design.AddPolicyRoute{Route: cfg.PolicyRoutes[0]}, design.AddPolicyBinding{Binding: cfg.PolicyBindings[0]}}}
			script, err := (paloalto.Renderer{}).Render(plan)
			if err != nil {
				t.Fatal(err)
			}
			back, _ := compileSet(t, forwardingLab+strings.Join(script.Commands, "\n")+"\n")
			if len(back.PolicyRoutes) != 1 || back.PolicyRoutes[0].Action != cfg.PolicyRoutes[0].Action {
				t.Fatalf("action changed in rendered configuration: %v", script.Commands)
			}
			if cfg.PolicyRoutes[0].Action != firemon.PolicyRouteForward {
				if _, err := (hillstone.Renderer{}).Render(plan); err == nil {
					t.Fatal("unsupported action rendered")
				}
			}
		})
	}
}

func TestPBFAlternativesAndIndependentPackets(t *testing.T) {
	t.Parallel()
	_, fw := compileSet(t, pbfStart+`set rulebase pbf rules first source-user ops
set rulebase pbf rules first action discard
`)
	e := query.New(fw, query.Options{})
	req := labRequest()
	got := queryLab(t, e, req, query.VerdictIndeterminate)
	if len(got.Discarded) != 1 || len(got.Discarded[0].Conditions) != 1 || !got.Discarded[0].Conditions[0].Matches || len(got.Paths) != 1 || !got.Paths[0].Decisions[0].PathConflict || got.Paths[0].Decisions[0].FallbackOutcome != query.OutcomePermit {
		t.Fatalf("conflicting alternatives lost: %+v", got)
	}
	req.Users = []string{"ops"}
	queryLab(t, e, req, query.VerdictDenied)
	req.Src, _ = traffic.ParseAddressSet("10.0.0.2/31")
	queryLab(t, e, req, query.VerdictPartial)
	req.Users = []string{"guest"}
	queryLab(t, e, req, query.VerdictAllowed)
}

func TestPBFWildcardIngress(t *testing.T) {
	t.Parallel()
	_, fw := compileSet(t, forwardingLab+`set rulebase pbf rules wildcard from zone any
set rulebase pbf rules wildcard action discard
set rulebase security rules pass action allow
`)
	queryLab(t, query.New(fw, query.Options{}), labRequest(), query.VerdictDenied)
}

func TestPBFMatchesSuppliedApplicationGroup(t *testing.T) {
	t.Parallel()
	_, fw := compileSet(t, pbfStart+`set application-group admin members ssh
set rulebase pbf rules first application admin
set rulebase pbf rules first action discard
`)
	e := query.New(fw, query.Options{})
	req := labRequest()
	queryLab(t, e, req, query.VerdictIndeterminate)
	req.Applications = []string{"ssh"}
	queryLab(t, e, req, query.VerdictDenied)
	req.Applications = []string{"ssl"}
	queryLab(t, e, req, query.VerdictAllowed)
}

func TestUnusablePBFExitCannotConfirmAccess(t *testing.T) {
	t.Parallel()
	for _, action := range []string{"egress-interface ghost", "egress-interface ethernet1/1 extra", "monitor profile test", "nexthop none", "egress-interface ethernet1/3"} {
		t.Run(action, func(t *testing.T) {
			t.Parallel()
			_, fw := compileSet(t, forwardingLab+`set zone elsewhere network layer3 ethernet1/3
set network virtual-router other interface ethernet1/3
set rulebase pbf rules steer from zone trust
set rulebase security rules allow action allow
set rulebase pbf rules steer action forward `+action+"\n")
			q := labRequest()
			q.Strict = true
			got := queryLab(t, query.New(fw, query.Options{}), q, query.VerdictIndeterminate)
			if len(got.ConfigurationGaps) == 0 {
				t.Fatal("missing PBF exit diagnostic")
			}
		})
	}
}
