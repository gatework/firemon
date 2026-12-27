package workflow

import (
	"testing"

	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

func TestHybridPartialLegsUseSamePackets(t *testing.T) {
	t.Parallel()
	space := func(src, service string) traffic.Space {
		in, err := intake.Parse(src, "203.0.113.80", service, intake.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return traffic.Space{Src: in.Src, Dst: in.Dst, Service: in.Service}
	}
	original := space("10.0.0.4", "80,443")
	wire := space("192.0.2.45", "80,443")
	physicalPermit := space("10.0.0.4", "80")
	physicalDeny := space("10.0.0.4", "443")
	permittedWire := space("192.0.2.45", "80")
	h := HybridHandoff{
		path: &query.Path{
			Original: original, Policy: original,
			Decisions: []query.Decision{
				{Space: traffic.NewRegion(physicalPermit), Outcome: query.OutcomePermit},
				{Space: traffic.NewRegion(physicalDeny), Outcome: query.OutcomeDeny},
			},
		},
		translation: query.Translation{Original: original, Translated: wire},
	}
	for _, tc := range []struct {
		cloud, want string
	}{
		{cloud: "denied", want: "denied"},
		{cloud: "allowed", want: "partial"},
		{cloud: "indeterminate", want: "indeterminate"},
	} {
		t.Run(tc.cloud, func(t *testing.T) {
			t.Parallel()
			evaluate := h.Evaluate("partial", func(s traffic.Space) (string, error) {
				if !s.Equal(permittedWire) {
					t.Fatalf("cloud evaluated %s instead of %s", s, permittedWire)
				}
				return tc.cloud, nil
			})
			got, err := evaluate(original)
			if err != nil || got != tc.want {
				t.Fatalf("hybrid verdict %s, want %s (error %v)", got, tc.want, err)
			}
		})
	}
}

func TestHybridUniformVerdictsDoNotUseCorrelationBudget(t *testing.T) {
	t.Parallel()
	in, err := intake.Parse("10.0.0.4", "203.0.113.80", "tcp/1-65", intake.Options{})
	if err != nil {
		t.Fatal(err)
	}
	original := traffic.Space{Src: in.Src, Dst: in.Dst, Service: in.Service}
	path := &query.Path{Original: original, Policy: original, Verdict: query.VerdictAllowed}
	for port := uint16(1); port <= 65; port++ {
		part := original
		part.Service = traffic.NewService(traffic.ProtocolTCP, traffic.AnyPort(), traffic.Port(port))
		path.Decisions = append(path.Decisions, query.Decision{Space: traffic.NewRegion(part), Outcome: query.OutcomePermit})
	}
	h := HybridHandoff{path: path, translation: query.Translation{Original: original, Translated: original}}
	evaluate := h.Evaluate("allowed", func(traffic.Space) (string, error) {
		t.Fatal("uniform cloud verdict was reevaluated")
		return "", nil
	})
	if got, err := evaluate(original); err != nil || got != "allowed" {
		t.Fatalf("hybrid verdict %s, want allowed (error %v)", got, err)
	}
}
