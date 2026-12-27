package planfile_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/converge"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/planfile"
	"github.com/gatework/firemon/platform"
	"github.com/gatework/firemon/traffic"
)

func TestHistoricalReviewInspection(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, time.November, 26, 3, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("192.0.2.5")
	body, err := json.Marshal(map[string]any{
		"model": firemon.ModelVersion - 1, "vendor": "hillstone", "expected": evidence.DigestString("old result"),
		"steps": []design.Step{{At: at}},
	})
	if err != nil {
		t.Fatal(err)
	}
	e := change.Envelope{Schema: change.SchemaVersion, Kind: "firemon.policy", Change: body, Meta: change.Meta{ID: "historical", Created: at},
		Target: device.Device{ID: firemon.ManagementID(ip), Mgmt: ip, Platform: "hillstone"},
		Script: change.Script{Commands: change.Commands("rule id 9")}, Baseline: evidence.DigestString("old baseline")}
	unsigned, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	e.Digest = evidence.DigestOf(unsigned)
	wire, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := planfile.Inspect(wire)
	if err != nil || doc.Digest() != e.Digest || doc.ModelVersion() != firemon.ModelVersion-1 {
		t.Fatalf("historical review could not be inspected: %v", err)
	}
	if _, err := planfile.Decode(wire); !errors.Is(err, planfile.ErrModelVersion) {
		t.Fatalf("historical review decoded for execution: %v", err)
	}
	if _, _, err := doc.ReplayContext(t.Context(), nil, platform.Platform{}, at); !errors.Is(err, planfile.ErrModelVersion) {
		t.Fatalf("historical review reached replay: %v", err)
	}
}

func TestReviewedChanges(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	for _, v := range platform.Vendors() {
		t.Run(v.String(), func(t *testing.T) {
			t.Parallel()
			b, err := os.ReadFile("../vendors/" + v.String() + "/testdata/basic.conf")
			if err != nil {
				t.Fatal(err)
			}
			pl, err := platform.For(v, platform.Options{})
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := pl.Parse(string(b))
			if err != nil {
				t.Fatal(err)
			}
			fw, err := firemon.Compile(cfg)
			if err != nil {
				t.Fatal(err)
			}
			src, err := traffic.ParseAddressSet("10.0.7.1")
			if err != nil {
				t.Fatal(err)
			}
			dst, err := traffic.ParseAddressSet("172.16.0.40")
			if err != nil {
				t.Fatal(err)
			}
			in := design.Intent{Src: src, Dst: dst, Service: traffic.AnyService(), Applications: []string{"ssh"}, Name: "ticket-22"}
			now := func() time.Time { return at }
			planner := design.New(fw, design.Options{Now: now, Naming: pl.Naming, Capabilities: pl.Capabilities})
			allow, err := planner.Plan(in)
			if err != nil {
				t.Fatal(err)
			}
			block, err := planner.PlanBlock(in)
			if err != nil {
				t.Fatal(err)
			}
			cleanup, err := converge.Plan(fw, converge.Analyze(fw, converge.Options{Now: now}), converge.Selection{}, converge.PlanOptions{Now: now, Naming: pl.Naming})
			if err != nil {
				t.Fatal(err)
			}
			type reviewedCase struct {
				name string
				plan *design.Plan
			}
			cases := []reviewedCase{{"allow", allow}, {"block", block.Plan}, {"cleanup", cleanup}}
			separate := in
			separate.Dst, _ = traffic.ParseAddressSet("172.16.0.41,172.16.0.43,172.16.0.45")
			opts := design.Options{Now: now, Naming: pl.Naming, Capabilities: pl.Capabilities, GroupThreshold: -1}
			individual, err := design.New(fw, opts).PlanBlock(separate)
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range individual.Changes {
				if _, grouped := c.(design.AddAddressGroup); grouped {
					t.Fatal("separate destination references were grouped")
				}
			}
			cases = append(cases, reviewedCase{"individual-references", individual.Plan})
			if v == firemon.VendorPaloAlto {
				ping := in
				ping.Applications = []string{"ping"}
				permitPing, err := planner.Plan(ping)
				if err != nil {
					t.Fatal(err)
				}
				blockPing, err := planner.PlanBlock(ping)
				if err != nil {
					t.Fatal(err)
				}
				cases = append(cases, reviewedCase{"permit-ping", permitPing}, reviewedCase{"block-ping", blockPing.Plan})
				in.Src, _ = traffic.ParseAddressSet("10.0.0.9")
				in.Dst, _ = traffic.ParseAddressSet("203.0.113.208")
				in.Service, _ = traffic.ParseServiceSet("tcp/443")
				in.Applications = nil
				in.NAT = &design.NATIntent{Mode: design.NATModeSource, Address: netip.MustParseAddr("198.51.100.200")}
				nat, err := planner.Plan(in)
				if err != nil {
					t.Fatal(err)
				}
				cases = append(cases, reviewedCase{"source-nat", nat})
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					d := device.Device{Mgmt: netip.MustParseAddr("192.0.2.13"), Platform: v.PlatformKey()}
					for _, other := range []device.Device{
						{Mgmt: d.Mgmt, Platform: "different-platform"},
						{ID: "different-member", Mgmt: d.Mgmt, Platform: d.Platform},
					} {
						if _, err := planfile.Seal(fw, pl, tc.plan, other, change.Meta{Created: at}, true); !errors.Is(err, planfile.ErrReview) {
							t.Fatalf("unexpected physical target accepted: %v", err)
						}
					}
					canceled, cancel := context.WithCancel(t.Context())
					cancel()
					if _, err := planfile.SealContext(canceled, fw, pl, tc.plan, d, change.Meta{Created: at}, true); !errors.Is(err, context.Canceled) {
						t.Fatalf("canceled seal: %v", err)
					}
					source := planfile.Source{Environment: "lab", Member: "edge-12", View: "inside"}
					e, err := planfile.SealWithSource(t.Context(), fw, pl, tc.plan, d, change.Meta{Created: at}, true, source)
					if err != nil {
						t.Fatal(err)
					}
					wire, err := json.MarshalIndent(e, "", "  ")
					if err != nil {
						t.Fatal(err)
					}
					doc, err := planfile.Decode(wire)
					if err != nil {
						t.Fatal(err)
					}
					if doc.Digest() != e.Digest || doc.Target().Mgmt != d.Mgmt || !doc.RequireActive() || doc.ObservationSource() != source {
						t.Fatal("review identity changed")
					}
					if profile := doc.DeploymentProfile(); profile != platform.DeploymentFor(v) || profile.Platform != d.Platform {
						t.Fatalf("reviewed deployment profile for %s: %+v", v, profile)
					}
					if _, err := planfile.Decode(bytes.ReplaceAll(wire, []byte(`"edge-12"`), []byte(`"edge-99"`))); err == nil {
						t.Fatal("accepted modified environment member")
					}
					if p, _, err := doc.ReplayContext(canceled, fw, pl, at); !errors.Is(err, context.Canceled) || p != nil {
						t.Fatalf("canceled replay: plan %v, error %v", p, err)
					}
					proved, script, err := doc.Replay(fw, pl, at.Add(time.Hour))
					if err != nil || !proved.Verified {
						t.Fatalf("replay: %v", err)
					}
					if !slices.Equal(change.Commands(pl.DeployCommands(script)...), doc.Script().Commands) || len(doc.Script().Rollback) == 0 {
						t.Fatal("reviewed script differs")
					}
					changed := fw.Config()
					changed.Hostname += "-other"
					other, err := firemon.Compile(changed)
					if err != nil {
						t.Fatal(err)
					}
					if _, _, err := doc.Replay(other, pl, at); !errors.Is(err, planfile.ErrReview) {
						t.Fatalf("different baseline: %v", err)
					}
					altered := pl
					altered.Render = func(p *design.Plan) (design.Script, error) {
						s, err := pl.Render(p)
						s.Rollback = append(s.Rollback, "different rollback")
						return s, err
					}
					if _, _, err := doc.Replay(fw, altered, at); !errors.Is(err, planfile.ErrReview) {
						t.Fatalf("changed renderer: %v", err)
					}
					e.Script.Commands[0].Text += " changed"
					bad, err := json.Marshal(e)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := planfile.Decode(bad); err == nil {
						t.Fatal("accepted edited envelope")
					}
				})
			}
		})
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"schema":1,"change":null}`))
	f.Fuzz(func(t *testing.T, input []byte) {
		d, err := planfile.Decode(input)
		if err == nil && (!d.Digest().Valid() || !d.Baseline().Valid() || len(d.Script().Commands) == 0) {
			t.Fatal("incomplete decoded artifact")
		}
	})
}

func Example() {
	p, _ := platform.For(firemon.VendorPaloAlto, platform.Options{})
	cfg, _ := p.Parse("")
	fw, _ := firemon.Compile(cfg)
	at := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	dst, _ := traffic.ParseAddressSet("192.0.2.20")
	service, _ := traffic.ParseServiceSet("tcp/22")
	block, _ := design.New(fw, design.Options{Now: func() time.Time { return at }, Naming: p.Naming, Capabilities: p.Capabilities}).PlanBlock(design.Intent{Dst: dst, Service: service})
	target := device.Device{Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "palo_alto"}
	e, err := planfile.Seal(fw, p, block.Plan, target, change.Meta{Created: at}, false)
	if err != nil {
		fmt.Println(err)
		return
	}
	payload, _ := json.Marshal(e)
	review, _ := planfile.Decode(payload)
	plan, _, err := review.Replay(fw, p, at)
	fmt.Println(review.Target().Mgmt, plan.Verified, err)
	// Output: 192.0.2.1 true <nil>
}

func TestDecodeRejectsConflictingObservationSources(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, time.November, 26, 3, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("192.0.2.5")
	target := device.Device{ID: firemon.ManagementID(ip), Mgmt: ip, Platform: "hillstone"}
	body, err := json.Marshal(map[string]any{
		"model": firemon.ModelVersion, "vendor": "hillstone", "expected": evidence.DigestString("result"),
		"steps":   []design.Step{{At: at}},
		"binding": planfile.Binding{Target: target, Environment: "lab", SSHPort: 22, TimeZone: "UTC"},
		"source":  planfile.Source{Snapshot: "unrelated"},
	})
	if err != nil {
		t.Fatal(err)
	}
	e := change.Envelope{Schema: change.SchemaVersion, Kind: "firemon.policy", Change: body, Meta: change.Meta{ID: "mixed", Created: at},
		Target: target, Script: change.Script{Commands: change.Commands("rule id 9")}, Baseline: evidence.DigestString("baseline")}
	unsigned, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	e.Digest = evidence.DigestOf(unsigned)
	wire, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := planfile.Decode(wire); !errors.Is(err, planfile.ErrReview) {
		t.Fatalf("decoded review with competing publication destinations: %v", err)
	}
}
