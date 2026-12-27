package oracle_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/change"
	netdevice "github.com/gatework/netops/v2/device"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/planfile"
	"github.com/gatework/firemon/platform"
)

func TestAccessAndBlockRejectMissingRollback(t *testing.T) {
	t.Parallel()
	d, ok := loadDevice(t, filepath.Join("..", "..", "vendors", "paloalto", "testdata", "basic.conf"))
	if !ok {
		t.Fatal("unrecognized fixture")
	}
	render := d.pl.Render
	d.pl.Render = func(p *design.Plan) (design.Script, error) {
		s, err := render(p)
		s.Rollback = nil
		return s, err
	}
	if len(designLoop(d, 3).failures) == 0 {
		t.Error("access passed without rollback")
	}
	if len(blockLoop(d, netip.MustParseAddr("172.16.0.10"), 443).failures) == 0 {
		t.Error("block passed without rollback")
	}
}

// replayChange checks the actual command artifact, not just the planner's
// in-memory projection. Each stage starts from the previous native text.
func replayChange(d device, p *design.Plan, r *loopResult) (*firemon.Firewall, error) {
	if !p.Ready() || d.scoped {
		return nil, errors.New("ineligible offline change")
	}
	r.designed++
	r.changes += len(p.Changes)
	review, script, err := reviewChange(d, p)
	if err != nil {
		return nil, fmt.Errorf("approval replay: %w", err)
	}
	r.approved++
	text, after, err := d.runCommands(d.text, script.Commands)
	if err != nil {
		return nil, fmt.Errorf("forward readback: %w", err)
	}
	if err := review.VerifyResult(after, at); err != nil {
		return nil, fmt.Errorf("forward verification: %w", err)
	}
	r.forward++
	_, restored, err := d.runCommands(text, script.Rollback)
	if err != nil {
		return nil, fmt.Errorf("rollback readback: %w", err)
	}
	if restored.Fingerprint() != d.fw.Fingerprint() {
		return nil, errors.New("rollback changed baseline")
	}
	r.restored++
	return after, nil
}

func (d device) binding() planfile.Binding {
	target := netdevice.Device{ID: "synthetic", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: d.fw.Vendor().PlatformKey()}
	return planfile.Binding{Target: target, SSHPort: 22, TimeZone: d.fw.Location().String(), TimeZoneFallback: d.fw.TimeZoneFallback()}
}

// A non-ready plan may contain proposals for human review. It must never
// provide a deployment envelope, including a partial script on error.
func (d device) refusedBySeal(p *design.Plan) bool {
	if p.Ready() {
		return false
	}
	env, err := planfile.SealBoundContext(context.Background(), d.fw, d.pl, p, change.Meta{Created: at}, false, d.binding())
	return errors.Is(err, planfile.ErrReview) && env.Digest == "" && len(env.Change) == 0 &&
		len(env.Script.Commands) == 0 && len(env.Script.Rollback) == 0
}

func reviewChange(d device, p *design.Plan) (*design.Plan, design.Script, error) {
	binding := d.binding()
	env, err := planfile.SealBoundContext(context.Background(), d.fw, d.pl, p, change.Meta{Created: at}, false, binding)
	if err != nil {
		return nil, design.Script{}, err
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return nil, design.Script{}, err
	}
	doc, err := planfile.Decode(raw)
	if err != nil {
		return nil, design.Script{}, err
	}
	if err := doc.CheckBinding(binding); err != nil {
		return nil, design.Script{}, err
	}
	review, script, err := doc.Replay(d.fw, d.pl, at)
	if err != nil {
		return nil, design.Script{}, err
	}
	if !review.Ready() || review.ExpectedFingerprint() != p.ExpectedFingerprint() || !slices.Equal(p.Bypassed, review.Bypassed) {
		return nil, design.Script{}, errors.New("review changed the proved scope")
	}
	// Independently check both transaction boundaries against the body that
	// will be fed to the simulator. A native commit never belongs in the body.
	wire := doc.Script()
	candidate := doc.DeploymentProfile().CandidateBoundary
	if !matchesTransaction(wire.Commands, script.Commands, candidate) || !matchesTransaction(wire.Rollback, script.Rollback, candidate) {
		return nil, design.Script{}, errors.New("missing or inconsistent transaction")
	}
	return review, script, nil
}

func matchesTransaction(wire []change.Command, body []string, candidate string) bool {
	if len(body) == 0 {
		return false
	}
	for _, line := range body {
		if strings.TrimSpace(line) == "" || strings.ContainsAny(line, "\r\n\x00") || line == candidate {
			return false
		}
	}
	if candidate != "" {
		return slices.Equal(wire, change.Commands(append(slices.Clone(body), candidate)...))
	}
	return slices.Equal(wire, change.Commands(slices.Concat([]string{"configure"}, body, []string{"exit"})...))
}

func (d device) runCommands(text string, commands []string) (string, *firemon.Firewall, error) {
	var err error
	if platform.DeploymentFor(d.pl.Vendor).CandidateBoundary != "" {
		text, err = panApply(text, commands)
	} else {
		text, err = stoneApply(text, commands)
	}
	if err != nil {
		return "", nil, err
	}
	cfg, err := d.pl.Parse(text)
	if err != nil {
		return "", nil, err
	}
	cfg.TimeZoneFallback = d.fw.TimeZoneFallback()
	fw, err := firemon.Compile(cfg)
	return text, fw, err
}

// StoneOS command bodies consist of indented attribute blocks and standalone
// removals. Accept only change blocks the simulator knows how to read.
func stoneApply(text string, commands []string) (string, error) {
	inBlock := false
	for _, c := range commands {
		if c == "exit" && inBlock {
			inBlock = false
			continue
		}
		if strings.HasPrefix(c, "  ") && inBlock {
			continue
		}
		head, _, _ := strings.Cut(strings.TrimPrefix(c, "no "), " ")
		if inBlock || !slices.Contains([]string{"rule", "address", "service", "servgroup", "schedule", "ip"}, head) {
			return "", errors.New("unsupported StoneOS change")
		}
		inBlock = !strings.HasPrefix(c, "no ")
	}
	if inBlock {
		return "", errors.New("unterminated StoneOS change")
	}
	return text + strings.Join(commands, "\n") + "\n", nil
}

func oneView(t *testing.T, text string) device {
	t.Helper()
	ds, ok, err := parseDevices(t.Context(), []byte(text))
	if err != nil || !ok || len(ds) != 1 {
		t.Fatalf("synthetic fixture: recognized=%t views=%d err=%v", ok, len(ds), err)
	}
	return ds[0]
}

func TestCleanupReplayBothPlatforms(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, text string }{
		{"panos", `set rulebase security rules live action deny
set address "unused client" ip-netmask 192.0.2.5/32
set address "unused client" description "rollback proof"
set address "unused client" tag [ test ]
`},
		{"stoneos", `Version 5.5
address "unused client"
  ip 192.0.2.5/32
  description "rollback proof"
exit
rule id 1
  action deny
  src-zone "Any"
  dst-zone "Any"
  src-addr "Any"
  dst-addr "Any"
  service "Any"
exit
`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := convergeLoop(oneView(t, tc.text))
			if !r.record(corpusCounts{}) || r.designed != 1 || r.restored != 1 || r.changes == 0 {
				t.Fatalf("cleanup did not complete: %+v", r)
			}
		})
	}
}

func TestReplayChecksObservedStateInBothDirections(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		forward bool
	}{{"forward", true}, {"rollback", false}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := oneView(t, "set rulebase security rules live action deny\nset address spare ip-netmask 192.0.2.7/32\n")
			render := d.pl.Render
			// The same faulty renderer is used for sealing and replay. Agreement
			// between them alone cannot attest the resulting configuration.
			d.pl.Render = func(p *design.Plan) (design.Script, error) {
				s, err := render(p)
				const extra = "set address unexpected ip-netmask 192.0.2.8/32"
				if tc.forward {
					s.Commands = append(s.Commands, extra)
				} else {
					s.Rollback = append(s.Rollback, extra)
				}
				return s, err
			}
			r := convergeLoop(d)
			if r.record(corpusCounts{}) || r.approved != 1 || (r.forward == 0) != tc.forward || r.restored != 0 {
				t.Fatalf("unexpected proof stage %+v", r)
			}
		})
	}
}

func TestBlockNoChangeIsDistinctFromRefusal(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, text        string
		noChange, refused int
	}{
		{"explicit deny", "set rulebase security rules live action deny", 1, 0},
		{"incomplete export", "set pre-rulebase security rules remote action deny", 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := oneView(t, tc.text)
			r := blockLoop(d, netip.MustParseAddr("203.0.113.66"), 445)
			if !r.record(corpusCounts{}) || r.refused != tc.refused || r.unchanged != tc.noChange || r.approved != 0 {
				t.Fatalf("unexpected block outcome %+v", r)
			}
		})
	}
}

func TestScopedBackupsAreReadOnly(t *testing.T) {
	t.Parallel()
	const text = `set vsys vsys1 rulebase security rules live action deny
set vsys tenant rulebase security rules live action allow`
	ds, ok, err := parseDevices(t.Context(), []byte(text))
	if err != nil || !ok || len(ds) != 2 {
		t.Fatalf("views=%d recognized=%t err=%v", len(ds), ok, err)
	}
	for _, d := range ds {
		if !d.scoped || len(d.fw.Rules()) != 1 {
			t.Fatal("ambiguous configuration available to change replay")
		}
	}
	if !oneView(t, "set vsys tenant rulebase security rules live action deny").scoped {
		t.Fatal("non-default policy available for unqualified change")
	}
}
