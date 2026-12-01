package planfile

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/change"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/converge"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/platform"
)

// ErrReview reports a change that cannot reproduce the reviewed result.
var ErrReview = errors.New("planfile: change differs from review")

const kind change.Kind = "firemon.policy"

type model struct {
	fw       *firemon.Firewall
	platform platform.Platform
}

func fingerprint(m model) evidence.Digest { return evidence.Digest(m.fw.Fingerprint()) }

// recipe contains only reproducible inputs. Runtime proof closures, rendered
// commands and caller-supplied verification flags cannot stand in for a proof.
type recipe struct {
	Model    int             `json:"model"`
	Vendor   firemon.Vendor  `json:"vendor"`
	Expected evidence.Digest `json:"expected"`
	Active   bool            `json:"require_active,omitempty"`
	Steps    []design.Step   `json:"steps,omitempty"`
	Findings []string        `json:"findings,omitempty"`
	Analyzed time.Time       `json:"analyzed,omitzero"`
}

func (*recipe) Kind() change.Kind { return kind }

func (r *recipe) Validate() error {
	if r == nil || r.Model != firemon.ModelVersion || !r.Vendor.Valid() || !r.Expected.Valid() {
		return fmt.Errorf("%w: invalid model version, vendor or expected fingerprint", ErrReview)
	}
	if (len(r.Steps) == 0) == (len(r.Findings) == 0) || (len(r.Findings) == 0) != r.Analyzed.IsZero() {
		return fmt.Errorf("%w: expected access steps or a dated cleanup selection", ErrReview)
	}
	for _, step := range r.Steps {
		if step.At.IsZero() {
			return fmt.Errorf("%w: missing design time", ErrReview)
		}
	}
	return nil
}

func (r *recipe) Eligible(m model) error {
	if m.fw == nil || m.fw.Vendor() != r.Vendor || m.platform.Vendor != r.Vendor || m.platform.Render == nil || m.platform.DeployCommands == nil {
		return fmt.Errorf("%w: different platform", ErrReview)
	}
	return nil
}

func (r *recipe) Satisfied(m model) bool { return fingerprint(m) == r.Expected }

func (r *recipe) Render(m model) (change.Script, error) {
	at := r.Analyzed
	if len(r.Steps) > 0 {
		at = r.Steps[len(r.Steps)-1].At
	}
	_, script, err := r.prove(m, at)
	if err != nil {
		return change.Script{}, err
	}
	return m.platform.DeploymentScript(script), nil
}

func apply(fw *firemon.Firewall, p *design.Plan) (*firemon.Firewall, error) {
	c := fw.Config()
	if err := design.Apply(c, p.Changes); err != nil {
		return nil, err
	}
	return firemon.Compile(c)
}

func (r *recipe) replay(m model, at time.Time) (*design.Plan, error) {
	if err := r.Eligible(m); err != nil {
		return nil, err
	}
	if len(r.Findings) != 0 {
		now := func() time.Time { return r.Analyzed }
		report := converge.Analyze(m.fw, converge.Options{Now: now})
		plan, err := converge.Plan(m.fw, report, converge.Selection{IDs: r.Findings}, converge.PlanOptions{Now: now, Naming: m.platform.Naming})
		if err != nil {
			return nil, err
		}
		return plan, plan.VerifyBefore(m.fw, at)
	}
	fw := m.fw
	var parts []*design.Plan
	var intents []design.Intent
	for i, step := range r.Steps {
		p := design.New(fw, design.Options{Naming: m.platform.Naming, Capabilities: m.platform.Capabilities,
			GroupThreshold: step.GroupThreshold, Now: func() time.Time { return step.At }})
		var part *design.Plan
		var err error
		if step.Block {
			b, e := p.PlanBlock(step.Intent)
			if e != nil {
				return nil, e
			}
			part = b.Plan
		} else if part, err = p.Plan(step.Intent); err != nil {
			return nil, err
		}
		if !part.Verified || len(part.Unknown) != 0 || len(part.Conflicts) != 0 {
			return nil, fmt.Errorf("%w: unproved request step", ErrReview)
		}
		parts = append(parts, part)
		intents = append(intents, step.Intent)
		if i+1 < len(r.Steps) && len(part.Changes) > 0 {
			if fw, err = apply(fw, part); err != nil {
				return nil, err
			}
		}
	}
	plan := design.Merge(parts...)
	return plan, design.VerifyParts(m.fw, plan, intents, at)
}

func sameScript(a, b change.Script) bool {
	return slices.Equal(a.Commands, b.Commands) && slices.Equal(a.Rollback, b.Rollback)
}

// Firemon addresses and leases a member by its management address.
func physicalTarget(target device.Device, vendor firemon.Vendor) bool {
	target = target.Normalize()
	return target.Mgmt.IsValid() && target.ID == firemon.ManagementID(target.Mgmt) && target.Platform == vendor.PlatformKey()
}

func (r *recipe) prove(m model, at time.Time) (*design.Plan, design.Script, error) {
	p, err := r.replay(m, at)
	if err != nil {
		return nil, design.Script{}, err
	}
	if !p.Ready() {
		return nil, design.Script{}, fmt.Errorf("%w: change is incomplete", ErrReview)
	}
	if evidence.Digest(p.ExpectedFingerprint()) != r.Expected {
		return nil, design.Script{}, fmt.Errorf("%w: predicted configuration", ErrReview)
	}
	s, err := m.platform.Render(p)
	return p, s, err
}

// Seal exports a verified access, block or safe cleanup for target. It checks
// the original proof and reproduces the exact script before returning the envelope.
// Active requires the target to be the active member at execution time.
func Seal(fw *firemon.Firewall, platform platform.Platform, p *design.Plan, target device.Device, meta change.Meta, active bool) (change.Envelope, error) {
	if ip, err := netip.ParseAddr(target.ID); target.ID == "" || (err == nil && ip.Unmap() == target.Mgmt.Unmap()) {
		target.ID = firemon.ManagementID(target.Mgmt)
	}
	if fw == nil || !p.Ready() || !physicalTarget(target, fw.Vendor()) {
		return change.Envelope{}, fmt.Errorf("%w: expected a complete change and a physical target", ErrReview)
	}
	if err := p.VerifyBefore(fw, meta.Created); err != nil {
		return change.Envelope{}, err
	}
	r := &recipe{Model: firemon.ModelVersion, Vendor: fw.Vendor(), Expected: evidence.Digest(p.ExpectedFingerprint()), Active: active || fw.HAEnabled(), Steps: p.Steps()}
	r.Findings, r.Analyzed = p.CleanupSelection()
	if meta.ID == "" {
		meta.ID = "firemon-" + string(r.Expected)
	}
	sealed, err := change.NewPlan(meta, target, model{fw, platform}, r, fingerprint)
	if err != nil {
		return change.Envelope{}, err
	}
	original, err := platform.Render(p)
	if err != nil {
		return change.Envelope{}, err
	}
	if !sameScript(platform.DeploymentScript(original), sealed.Script()) {
		return change.Envelope{}, fmt.Errorf("%w: original script or rollback", ErrReview)
	}
	return sealed.Envelope()
}

// Document is a digest-checked artifact. Replay verifies its policy on a live baseline.
type Document struct {
	plan   *change.Plan[model]
	recipe *recipe
	digest evidence.Digest
}

// Decode opens a single forward Firemon envelope without contacting a device.
func Decode(data []byte) (*Document, error) {
	if !json.Valid(data) {
		return nil, fmt.Errorf("%w: invalid JSON document", ErrReview)
	}
	codec, err := change.NewCodec(fingerprint, change.DecodeAs[model, *recipe](kind))
	if err != nil {
		return nil, err
	}
	p, err := codec.Decode(data)
	if err != nil {
		return nil, err
	}
	r, ok := p.Change().(*recipe)
	if !ok || p.Inverted() || !physicalTarget(p.Target(), r.Vendor) {
		return nil, fmt.Errorf("%w: expected a forward plan with a device platform", ErrReview)
	}
	// The codec verified the digest of the original wire representation.
	// Preserve that identity even if Go normalizes an equivalent input spelling.
	var stamp struct {
		Digest evidence.Digest `json:"digest"`
	}
	if err := json.Unmarshal(data, &stamp); err != nil {
		return nil, err
	}
	return &Document{plan: p, recipe: r, digest: stamp.Digest}, nil
}

// Target returns the reviewed physical device.
func (d *Document) Target() device.Device { return d.plan.Target() }

// Digest identifies the exact approved envelope.
func (d *Document) Digest() evidence.Digest { return d.digest }

// Vendor identifies the parser required by the reviewed plan.
func (d *Document) Vendor() firemon.Vendor { return d.recipe.Vendor }

// RequireActive reports whether execution needs positive HA role evidence.
func (d *Document) RequireActive() bool { return d.recipe.Active }

// Script returns the command and rollback sequences as reviewed, including device transaction boundaries.
func (d *Document) Script() change.Script { return d.plan.Script() }

// Baseline identifies the reviewed source configuration.
func (d *Document) Baseline() evidence.Digest { return d.plan.Baseline() }

// Replay checks the baseline, intent at the execution instant, expected result and
// both transport command sequences before returning the proved plan for deployment.
func (d *Document) Replay(fw *firemon.Firewall, platform platform.Platform, at time.Time) (*design.Plan, design.Script, error) {
	if fw == nil || at.IsZero() || evidence.Digest(fw.Fingerprint()) != d.Baseline() {
		return nil, design.Script{}, fmt.Errorf("%w: baseline or execution time", ErrReview)
	}
	p, s, err := d.recipe.prove(model{fw, platform}, at)
	if err != nil {
		return nil, design.Script{}, err
	}
	if !sameScript(platform.DeploymentScript(s), d.Script()) {
		return nil, design.Script{}, fmt.Errorf("%w: command or rollback differs", ErrReview)
	}
	return p, s, nil
}
