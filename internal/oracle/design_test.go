package oracle_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/corpus"
	"github.com/gatework/firemon/internal/oracle"
	"github.com/gatework/firemon/platform"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// A device holds one evaluated policy view. The complete backup stays
// private and is used only by the offline command simulator.
type device struct {
	text   string
	fw     *firemon.Firewall
	pl     platform.Platform
	scoped bool
}

func (d device) planner() *design.Planner {
	return design.New(d.fw, design.Options{Now: func() time.Time { return at }, Naming: d.pl.Naming, Capabilities: d.pl.Capabilities})
}

func loadDevice(tb testing.TB, path string) (device, bool) {
	tb.Helper()
	d, ok, err := readDevice(path)
	if err != nil {
		tb.Fatal(err)
	}
	return d, ok
}

func readDevice(path string) (device, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return device{}, false, err
	}
	ds, ok, err := parseDevices(context.Background(), raw)
	if err != nil || !ok {
		return device{}, ok, err
	}
	if len(ds) != 1 {
		return device{}, true, errors.New("fixture must identify one policy view")
	}
	return ds[0], true, nil
}

func parseDevices(ctx context.Context, raw []byte) ([]device, bool, error) {
	name := corpus.Identify(raw)
	if name == "" {
		return nil, false, nil
	}
	vendor, err := firemon.ParseVendor(name)
	if err != nil {
		return nil, true, err
	}
	text := string(raw)
	if !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	_, zone := platform.IdentifyConfig(text)
	loc := time.UTC
	if zone != "" {
		loc, err = time.LoadLocation(zone)
		if err != nil {
			return nil, true, err
		}
	}
	pl, err := platform.For(vendor, platform.Options{Location: loc})
	if err != nil {
		return nil, true, err
	}
	views, err := pl.ParseViewsContext(ctx, text)
	if err != nil {
		return nil, true, err
	}
	ds := make([]device, 0, len(views))
	for _, cfg := range views {
		cfg.TimeZoneFallback = zone == ""
		fw, err := firemon.Compile(cfg)
		if err != nil {
			return nil, true, err
		}
		ds = append(ds, device{text: text, fw: fw, pl: pl, scoped: len(views) > 1 || fw.VirtualSystem() != ""})
	}
	return ds, true, nil
}

// Keep the proof stages separate. A refusal or an empty sample never
// counts as a successful command replay.
type loopResult struct {
	designed, unchanged, refused    int
	review, terminal                int
	candidates, attempts, overrides int
	approved, forward, restored     int
	changes, packets                int
	failures                        []string
}

func (r loopResult) record(c corpusCounts) bool {
	c["candidates"] += r.candidates
	c["attempts"] += r.attempts
	c["overrides"] += r.overrides
	c["designed"] += r.designed
	c["unchanged"] += r.unchanged
	c["refused"] += r.refused
	c["review"] += r.review
	c["terminal_denies"] += r.terminal
	c["approved"] += r.approved
	c["forward_verified"] += r.forward
	c["rollback_verified"] += r.restored
	c["approval_failures"] += r.designed - r.approved
	c["forward_failures"] += r.approved - r.forward
	c["rollback_failures"] += r.forward - r.restored
	c["changes"] += r.changes
	c["packets"] += r.packets
	if r.candidates == 0 {
		c["no_candidates"]++
	}
	return len(r.failures) == 0 && r.attempts == r.designed+r.refused+r.unchanged+r.review && r.designed == r.approved && r.approved == r.forward && r.forward == r.restored
}

func checkChangeViews(t *testing.T, run func(device) loopResult) {
	t.Helper()
	checkCorpus(t, func(d device, c corpusCounts) bool {
		if d.scoped {
			c["unsupported_scope"]++
			return true
		}
		return run(d).record(c)
	})
}

// designLoop designs access for denied single packets drawn from rule
// boundaries, then proves each plan: once applied, the packet is allowed;
// packets next to it decide as before; and the rendered commands read back
// to the predicted configuration.
func designLoop(d device, limit int) loopResult {
	engine := query.New(d.fw, query.Options{Now: func() time.Time { return at }})
	planner := d.planner()
	zones := zoneNames(d.fw)
	var res loopResult
	var candidates []oracle.Packet
	seen := map[oracle.Packet]bool{}
	for _, r := range d.fw.Rules() {
		if r.Ignored() {
			continue
		}
		for _, p := range boundaryPackets(r, zones) {
			if p, ok := denied(engine, p); ok && !seen[p] {
				seen[p] = true
				candidates = append(candidates, p)
			}
		}
	}
	res.candidates = len(candidates)
	step := max(1, len(candidates)/max(limit, 1))
	for i := 0; i < len(candidates) && res.attempts < limit; i += step {
		p := candidates[i]
		res.attempts++
		if msg := proveDesign(d, planner, p, i, &res); msg != "" {
			res.failures = append(res.failures, msg)
		}
	}
	return res
}

// denied returns the packet as the policy sees it when the engine
// certainly denies it on one untranslated path.
func denied(engine *query.Engine, p oracle.Packet) (oracle.Packet, bool) {
	res, err := engine.Query(query.Request{Src: host(p.Src), Dst: host(p.Dst), Service: p.Service(), FromZone: p.From, ToZone: p.To, At: at, Strict: true})
	if err != nil || res.Incomplete || len(res.ConfigurationGaps) != 0 || len(res.UnknownZones) != 0 || len(res.Paths) != 1 || res.Verdict != query.VerdictDenied {
		return p, false
	}
	path := res.Paths[0]
	if path.DestinationNAT != nil || len(path.SourceNAT) > 0 || len(path.NATUncertain) > 0 || len(path.Conditions) > 0 || path.From == "" || path.To == "" {
		return p, false
	}
	p.From, p.To = path.From, path.To
	return p, true
}

func proveDesign(d device, planner *design.Planner, p oracle.Packet, n int, res *loopResult) string {
	intent := design.Intent{
		Src: host(p.Src), Dst: host(p.Dst), Service: p.Service(), FromZone: p.From, ToZone: p.To,
		// The oracle models application, user and URL rules as possible
		// matches: design under the same strict reading.
		Name: fmt.Sprintf("ORACLE-%d", n), Strict: true,
	}
	plan, err := planner.Plan(intent)
	if err != nil {
		return fmt.Sprintf("%v: plan: %v", p, err)
	}
	if len(plan.Bypassed) > 0 {
		if !terminalDefault(d.fw, p, plan.Bypassed) {
			return "unrequested deny override"
		}
		res.terminal++
	}
	if plan.Status == design.StatusConflict {
		if !d.refusedBySeal(plan) {
			return "conflicting change marked ready"
		}
		intent.Override = true
		plan, err = planner.Plan(intent)
		if err != nil {
			return fmt.Sprintf("override plan: %v", err)
		}
		res.overrides++
	}
	switch plan.Status {
	case design.StatusChange:
		if !plan.Ready() {
			return "change lacks a complete proof"
		}
	case design.StatusNoChange:
		return "denied packet reported as already allowed"
	case design.StatusConflict, design.StatusIndeterminate:
		if !d.refusedBySeal(plan) {
			return "unsettled access exposed a deployment"
		}
		res.refused++
		return ""
	case design.StatusUnset:
		return "missing design decision"
	}
	after, err := replayChange(d, plan, res)
	if err != nil {
		return err.Error()
	}
	res.packets++
	if v := oracle.Decide(after, p, at); v.Action() != firemon.ActionPermit || !v.Settled() {
		return "approved packet not certainly permitted"
	}
	for _, q := range neighbours(p) {
		res.packets++
		if !sameTreatment(oracle.Decide(d.fw, q, at), oracle.Decide(after, q, at)) {
			return "access changed a neighbouring packet"
		}
	}
	return ""
}

// The only implicit exception is the terminal default-style deny for
// the packet's entire address family. Read the actual final rule and
// first-match decision independently of the planner's reported IDs.
func terminalDefault(fw *firemon.Firewall, p oracle.Packet, bypassed []string) bool {
	if len(bypassed) != 1 || p.Src.Is4() != p.Dst.Is4() {
		return false
	}
	v := oracle.Decide(fw, p, at)
	if v.Rule == nil || len(v.Possible) != 0 || v.Rule.ID() != bypassed[0] || v.Action() != firemon.ActionDeny || !v.Rule.Decidable() || v.Rule.Scheduled() {
		return false
	}
	m, s := v.Rule.Match(), v.Rule.Spec()
	family := traffic.AnyIPv4()
	if p.Src.Is6() {
		family = traffic.AnyIPv6()
	}
	if len(s.From) != 0 || len(s.To) != 0 || s.Scope != firemon.ZoneScopeAny || !m.Service.IsAny() || !m.Src.ContainsSet(family) || !m.Dst.ContainsSet(family) {
		return false
	}
	for _, r := range slices.Backward(fw.Rules()) {
		if !r.Ignored() {
			return r.RuleNumber() == v.Rule.RuleNumber()
		}
	}
	return false
}

// neighbours are the packets one step away in each dimension.
func neighbours(p oracle.Packet) []oracle.Packet {
	var out []oracle.Packet
	for _, a := range []netip.Addr{p.Src.Prev(), p.Src.Next()} {
		if a.IsValid() {
			q := p
			q.Src = a
			out = append(out, q)
		}
	}
	for _, a := range []netip.Addr{p.Dst.Prev(), p.Dst.Next()} {
		if a.IsValid() {
			q := p
			q.Dst = a
			out = append(out, q)
		}
	}
	if !p.Protocol.HasPorts() {
		return out // ports do not exist: the neighbour would be the packet
	}
	if p.SrcPort > 0 {
		q := p
		q.SrcPort--
		out = append(out, q)
	}
	if p.SrcPort < 65535 {
		q := p
		q.SrcPort++
		out = append(out, q)
	}
	if p.DstPort > 0 {
		q := p
		q.DstPort--
		out = append(out, q)
	}
	if p.DstPort < 65535 {
		q := p
		q.DstPort++
		out = append(out, q)
	}
	return out
}

func reportLoop(t *testing.T, r loopResult) {
	t.Helper()
	t.Logf("designed=%d restored=%d refused=%d failures=%d", r.designed, r.restored, r.refused, len(r.failures))
	for _, f := range r.failures {
		t.Error(f)
	}
}

func TestDesignLoop_Fixtures(t *testing.T) {
	t.Parallel()
	for _, vendor := range []string{"hillstone", "paloalto"} {
		t.Run(vendor, func(t *testing.T) {
			t.Parallel()
			d, ok := loadDevice(t, filepath.Join("..", "..", "vendors", vendor, "testdata", "basic.conf"))
			if !ok {
				t.Fatal("fixture not recognised")
			}
			r := designLoop(d, 10)
			reportLoop(t, r)
			if !r.record(corpusCounts{}) || r.restored == 0 {
				t.Error("no complete access replay")
			}
		})
	}
}

// TestDesignLoop_Corpus proves designs on every configuration of the
// private corpus; it prints aggregate counts only (TST-3).
func TestDesignLoop_Corpus(t *testing.T) {
	t.Parallel()
	checkChangeViews(t, func(d device) loopResult { return designLoop(d, 12) })
}

func TestTerminalDefaultRequiresAnUnrestrictedLastDeny(t *testing.T) {
	t.Parallel()
	p := oracle.Packet{Src: netip.MustParseAddr("192.0.2.1"), Dst: netip.MustParseAddr("198.51.100.1"), From: "a", To: "b", Protocol: traffic.ProtocolTCP, SrcPort: 50000, DstPort: 443}
	for _, tc := range []struct {
		name, extra string
		want        bool
	}{
		{"terminal", "", true},
		{"specific", "set rulebase security rules deny source 192.0.2.0/24", false},
		{"scoped", "set rulebase security rules deny from a", false},
		{"not last", "set rulebase security rules next action allow", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := oneView(t, "set rulebase security rules deny action deny\n"+tc.extra)
			id := d.fw.Rules()[0].ID()
			if terminalDefault(d.fw, p, []string{id}) != tc.want || terminalDefault(d.fw, p, []string{id, id}) {
				t.Fatal("wrong exception scope for the final deny")
			}
		})
	}
}
