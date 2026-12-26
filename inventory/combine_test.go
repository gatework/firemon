package inventory_test

import (
	"errors"
	"testing"
	"time"

	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/inventory"
)

func TestCombineBindsTranslatedPartsToMember(t *testing.T) {
	t.Parallel()
	inv := natLab(t)
	var selected []inventory.ClusterPlan
	for _, src := range []string{"198.51.100.5", "198.51.100.6"} {
		q := request(src, "203.0.113.10", "tcp/443")
		tr, err := inv.Locate(q)
		if err != nil {
			t.Fatal(err)
		}
		in := design.Intent{Src: q.Src, Dst: q.Dst, Service: q.Service, Name: "web"}
		plans, err := inv.PlanTrace(tr, in)
		if err != nil || len(plans) != 2 {
			t.Fatalf("expected both gateways: %d, %v", len(plans), err)
		}
		selected = append(selected, plans...)
		edited := false
		for i := range tr.Crossings {
			if len(tr.Crossings[i].Upstream) > 0 {
				tr.Crossings[i].Upstream[0].Translated.Service = q.Service
				edited = true
			}
		}
		if _, err := inv.PlanTrace(tr, in); !edited || !errors.Is(err, inventory.ErrTraceChanged) {
			t.Fatalf("edited handoff trusted: %v", err)
		}
	}
	got, err := inv.CombinePlansContext(t.Context(), selected)
	if err != nil || len(got) != 2 {
		t.Fatalf("combined NAT: %v, %d clusters", err, len(got))
	}
	for _, cp := range got {
		steps := cp.Plan.Steps()
		if len(steps) != 2 || !cp.Plan.Verified {
			t.Fatalf("missing member proofs: %d, %v", len(steps), cp.Plan.VerifyError)
		}
		for _, step := range steps {
			want := "tcp/443"
			if cp.Cluster == "core" {
				want = "tcp/8443"
			}
			if step.Intent.Service.String() != want || !step.At.Equal(now) {
				t.Fatalf("%s: %+v", cp.Cluster, step)
			}
		}
	}
	if _, err = inv.Applied(got); err != nil {
		t.Fatal(err)
	}
	if _, err = natLab(t).CombinePlansContext(t.Context(), selected); !errors.Is(err, inventory.ErrTraceChanged) {
		t.Fatalf("second inventory accepted proofs: %v", err)
	}
	fixed, _, err := inv.At(now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = fixed.CombinePlansContext(t.Context(), selected); !errors.Is(err, inventory.ErrTraceChanged) {
		t.Fatalf("second clock accepted proofs: %v", err)
	}
	selected[0].Parts[0].FromZone = "forged"
	if _, err = inv.CombinePlansContext(t.Context(), selected); !errors.Is(err, inventory.ErrTraceChanged) {
		t.Fatalf("edited parts accepted: %v", err)
	}
}

func TestCombineRejectsAlteredApproval(t *testing.T) {
	t.Parallel()
	inv := lab(t)
	q := request("10.1.0.4", "10.2.0.5", "tcp/443")
	plans, err := inv.Plan(design.Intent{Src: q.Src, Dst: q.Dst, Service: q.Service, Name: "web"})
	if err != nil || len(plans) != 1 {
		t.Fatalf("fixture: %v, %d", err, len(plans))
	}
	plans[0].Plan.Intent.Override = true
	if _, err = inv.CombinePlansContext(t.Context(), plans); err == nil {
		t.Fatal("changed authorization accepted")
	}
}
