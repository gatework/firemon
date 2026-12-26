package design_test

import (
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

func TestApplicationGroupIsNotOneSignature(t *testing.T) {
	t.Parallel()
	cfg := lab()
	cfg.Applications = firemon.ServiceBook{"admin": {firemon.PortEntry(6, traffic.Port(22))}}
	cfg.ApplicationGroups = map[string][]string{"admin": {"ssh", "other"}}
	in := intent(t, "10.0.1.5", "172.16.0.10", "tcp/22")
	in.Applications = []string{"admin"}
	for _, p := range []*design.Plan{plan(t, cfg, in), blockPlan(t, cfg, in).Plan} {
		if p.Verified || len(p.Changes) != 0 || p.Status != design.StatusIndeterminate {
			t.Fatalf("ambiguous target %s, changes %v", p.Status, describe(p.Changes))
		}
	}
}

func TestTemporaryApplication(t *testing.T) {
	t.Parallel()
	cfg := lab()
	cfg.Applications = firemon.ServiceBook{"ssh": {firemon.PortEntry(6, traffic.Port(22))}, "other": {firemon.PortEntry(6, traffic.Port(22))}}
	in := intent(t, "10.0.1.5", "172.16.0.10", "tcp/22")
	in.Applications = []string{"ssh"}
	in.Until = now.Add(time.Hour)
	p := plan(t, cfg, in)
	if !p.Ready() {
		t.Fatalf("temporary app: %v, %s", p.Unknown, p.VerifyError)
	}
	if err := design.Apply(cfg, p.Changes); err != nil {
		t.Fatal(err)
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.VerifyResult(fw, in.Until.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	e := query.New(fw, query.Options{})
	for _, tc := range []struct {
		app  string
		at   time.Time
		want query.Verdict
	}{{"ssh", now, query.VerdictAllowed}, {"other", now, query.VerdictDenied}, {"ssh", in.Until, query.VerdictDenied}} {
		request := in.Request(tc.at)
		request.Applications, request.Strict = []string{tc.app}, true
		result, err := e.Query(request)
		if err != nil {
			t.Fatal(err)
		}
		if result.Verdict != tc.want {
			t.Fatalf("%s at %s: got %s, want %s", tc.app, tc.at, result.Verdict, tc.want)
		}
	}
}
