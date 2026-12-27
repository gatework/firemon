package planfile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/converge"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/platform"
)

// ErrReview reports a change that cannot reproduce the reviewed result.
var ErrReview = errors.New("planfile: change differs from review")

// ErrModelVersion reports a plan reviewed with different evaluation semantics.
var ErrModelVersion = fmt.Errorf("%w: incompatible model version", ErrReview)

const kind change.Kind = "firemon.policy"

// Source identifies the managed configuration that supplied the baseline.
// An empty source denotes a directly read device or an operator's local file.
type Source struct {
	Snapshot    string `json:"snapshot,omitempty"`
	Environment string `json:"environment,omitempty"`
	Member      string `json:"member,omitempty"`
	View        string `json:"view,omitempty"`
}

type model struct {
	fw       *firemon.Firewall
	platform platform.Platform
	// replayed is the script independently reproduced for sealing this baseline.
	replayed change.Script
}

func fingerprint(m model) evidence.Digest { return evidence.Digest(m.fw.Fingerprint()) }

// recipe contains only reproducible inputs. Runtime proof closures, rendered
// commands and caller-supplied verification flags cannot stand in for a proof.
type recipe struct {
	Segment  *Segment        `json:"segment,omitempty"`
	Binding  *Binding        `json:"binding,omitempty"`
	Source   Source          `json:"source,omitzero"`
	Model    int             `json:"model"`
	Vendor   firemon.Vendor  `json:"vendor"`
	Expected evidence.Digest `json:"expected"`
	Active   bool            `json:"require_active,omitempty"`
	Bypassed []string        `json:"bypassed_denies,omitempty"`
	Steps    []design.Step   `json:"steps,omitempty"`
	Findings []string        `json:"findings,omitempty"`
	Analyzed time.Time       `json:"analyzed,omitzero"`
}

func (*recipe) Kind() change.Kind { return kind }

func (r *recipe) Validate() error {
	if r == nil || platform.DeploymentFor(r.Vendor).Platform == "" || !r.Expected.Valid() {
		return fmt.Errorf("%w: invalid vendor or expected fingerprint", ErrReview)
	}
	if r.Model <= 0 || r.Model > firemon.ModelVersion {
		return fmt.Errorf("%w: unsupported model %d", ErrModelVersion, r.Model)
	}
	if (len(r.Steps) == 0) == (len(r.Findings) == 0) || (len(r.Findings) == 0) != r.Analyzed.IsZero() {
		return fmt.Errorf("%w: expected access steps or a dated cleanup selection", ErrReview)
	}
	if r.Segment != nil && (len(r.Steps) == 0 || !r.Segment.valid(len(r.Steps))) {
		return fmt.Errorf("%w: incomplete segment", ErrReview)
	}
	s := r.Source
	if r.Binding != nil && s != (Source{}) {
		return fmt.Errorf("%w: binding and configuration source are mutually exclusive", ErrReview)
	}
	if (s.Environment == "") != (s.Member == "") || (s.View != "" && s.Environment == "") || (s.Environment != "" && s.Snapshot != "") {
		return fmt.Errorf("%w: inconsistent configuration source", ErrReview)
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
	if len(m.replayed.Commands) == 0 {
		return change.Script{}, fmt.Errorf("%w: no reproduced commands", ErrReview)
	}
	return m.replayed, nil
}

func (r *recipe) replay(ctx context.Context, m model, at time.Time) (*design.Plan, error) {
	if err := r.Eligible(m); err != nil {
		return nil, err
	}
	if r.Binding != nil && r.Binding.TimeZoneFallback != m.fw.TimeZoneFallback() {
		return nil, fmt.Errorf("%w: device time zone evidence changed", ErrReview)
	}
	if len(r.Findings) != 0 {
		now := func() time.Time { return r.Analyzed }
		report, err := converge.AnalyzeContext(ctx, m.fw, converge.Options{Now: now})
		if err != nil {
			return nil, err
		}
		plan, err := converge.PlanContext(ctx, m.fw, report, converge.Selection{IDs: r.Findings}, converge.PlanOptions{Now: now, Naming: m.platform.Naming})
		if err != nil {
			return nil, err
		}
		return plan, plan.VerifyBeforeContext(ctx, m.fw, at)
	}
	fw := m.fw
	var parts []*design.Plan
	var intents []design.Intent
	for i, step := range r.Steps {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		p := design.New(fw, design.Options{Naming: m.platform.Naming, Capabilities: m.platform.Capabilities,
			GroupThreshold: step.GroupThreshold, Now: func() time.Time { return step.At }})
		var part *design.Plan
		var err error
		if step.Block {
			b, e := p.PlanBlockContext(ctx, step.Intent)
			if e != nil {
				return nil, e
			}
			part = b.Plan
		} else if part, err = p.PlanContext(ctx, step.Intent); err != nil {
			return nil, err
		}
		if !part.Verified || len(part.Unknown) != 0 || len(part.Conflicts) != 0 {
			return nil, fmt.Errorf("%w: unproved request step", ErrReview)
		}
		parts = append(parts, part)
		intents = append(intents, step.Intent)
		if i+1 < len(r.Steps) && len(part.Changes) > 0 {
			if fw, err = part.ApplyTo(fw); err != nil {
				return nil, err
			}
		}
	}
	plan := design.Merge(parts...)
	return plan, design.VerifyPartsContext(ctx, m.fw, plan, intents, at)
}

func sameScript(a, b change.Script) bool {
	return slices.Equal(a.Commands, b.Commands) && slices.Equal(a.Rollback, b.Rollback)
}

// Firemon addresses and leases a member by its management address.
func physicalTarget(target device.Device, vendor firemon.Vendor) bool {
	target = target.Normalize()
	key := platform.DeploymentFor(vendor).Platform
	return key != "" && target.Mgmt.IsValid() && target.ID == firemon.ManagementID(target.Mgmt) && target.Platform == key
}

func (r *recipe) prove(ctx context.Context, m model, at time.Time) (*design.Plan, design.Script, error) {
	p, err := r.replay(ctx, m, at)
	if err != nil {
		return nil, design.Script{}, err
	}
	if !p.Ready() {
		return nil, design.Script{}, fmt.Errorf("%w: change is incomplete", ErrReview)
	}
	if evidence.Digest(p.ExpectedFingerprint()) != r.Expected {
		return nil, design.Script{}, fmt.Errorf("%w: predicted configuration", ErrReview)
	}
	if !slices.Equal(p.Bypassed, r.Bypassed) {
		return nil, design.Script{}, fmt.Errorf("%w: affected deny rules", ErrReview)
	}
	s, err := m.platform.Render(p)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return nil, design.Script{}, err
	}
	return p, s, nil
}

// Seal exports a verified access, block or safe cleanup for target. It checks
// the original proof and reproduces the exact script before returning the envelope.
// Active requires the target to be the active member at execution time.
func Seal(fw *firemon.Firewall, platform platform.Platform, p *design.Plan, target device.Device, meta change.Meta, active bool) (change.Envelope, error) {
	return SealContext(context.Background(), fw, platform, p, target, meta, active)
}

// SealContext reproduces the reviewed change using the caller's operation context.
func SealContext(ctx context.Context, fw *firemon.Firewall, platform platform.Platform, p *design.Plan, target device.Device, meta change.Meta, active bool) (change.Envelope, error) {
	return SealSelection(ctx, fw, platform, p, target, meta, active, Selection{})
}

// SealBoundContext includes the source inventory, SSH endpoint and parser inputs
// in the reviewed digest while retaining the physical device as the execution key.
func SealBoundContext(ctx context.Context, fw *firemon.Firewall, platform platform.Platform, p *design.Plan, meta change.Meta, active bool, b Binding) (change.Envelope, error) {
	return SealSelection(ctx, fw, platform, p, b.Target, meta, active, Selection{Binding: &b})
}

// SealWithSource binds the observation source to a portable approval.
func SealWithSource(ctx context.Context, fw *firemon.Firewall, platform platform.Platform, p *design.Plan, target device.Device, meta change.Meta, active bool, source Source) (change.Envelope, error) {
	return SealSelection(ctx, fw, platform, p, target, meta, active, Selection{Source: source})
}

// SealSelection binds the observation source and any partial order to the reproduced plan.
func SealSelection(ctx context.Context, fw *firemon.Firewall, platform platform.Platform, p *design.Plan, target device.Device, meta change.Meta, active bool, selected Selection) (change.Envelope, error) {
	if b := selected.Binding; b != nil {
		if selected.Source != (Source{}) || target.Mgmt != b.Target.Mgmt || target.Platform != b.Target.Platform {
			return change.Envelope{}, ErrReview
		}
		target = b.Target.Clone()
		target.ID = firemon.ManagementID(target.Mgmt)
		if err := b.Validate(target); err != nil {
			return change.Envelope{}, err
		}
	}
	if ip, err := netip.ParseAddr(target.ID); target.ID == "" || (err == nil && ip.Unmap() == target.Mgmt.Unmap()) {
		target.ID = firemon.ManagementID(target.Mgmt)
	}
	if fw == nil || !p.Ready() || !physicalTarget(target, fw.Vendor()) {
		return change.Envelope{}, fmt.Errorf("%w: expected a complete change and a physical target", ErrReview)
	}
	if err := p.VerifyBeforeContext(ctx, fw, meta.Created); err != nil {
		return change.Envelope{}, err
	}
	r := &recipe{Binding: selected.Binding, Source: selected.Source, Model: firemon.ModelVersion, Vendor: fw.Vendor(), Expected: evidence.Digest(p.ExpectedFingerprint()),
		Active: active || fw.HAEnabled(), Bypassed: slices.Clone(p.Bypassed), Steps: p.Steps()}
	if selected.Segment != nil {
		segment, err := selected.Segment.bind(ctx, target.Mgmt, p.Baseline, r.Steps)
		if err != nil {
			return change.Envelope{}, err
		}
		r.Segment = segment
	}
	r.Findings, r.Analyzed = p.CleanupSelection()
	if meta.ID == "" {
		meta.ID = "firemon-" + string(r.Expected)
	}
	at := r.Analyzed
	if len(r.Steps) > 0 {
		at = r.Steps[len(r.Steps)-1].At
	}
	m := model{fw: fw, platform: platform}
	_, reproduced, err := r.prove(ctx, m, at)
	if err != nil {
		return change.Envelope{}, err
	}
	m.replayed = platform.DeploymentScript(reproduced)
	codec, err := change.NewCodec(fingerprint, change.DecodeAs[model, *recipe](kind))
	if err != nil {
		return change.Envelope{}, err
	}
	sealed, err := codec.NewPlan(meta, target, m, r)
	if err != nil {
		return change.Envelope{}, err
	}
	original, err := platform.Render(p)
	if err != nil {
		return change.Envelope{}, err
	}
	if err := ctx.Err(); err != nil {
		return change.Envelope{}, err
	}
	if !sameScript(platform.DeploymentScript(original), sealed.Script()) {
		return change.Envelope{}, fmt.Errorf("%w: original script or rollback", ErrReview)
	}
	return sealed.Envelope()
}

// Document is a digest-checked artifact. Replay verifies its policy on a live baseline.
type Document struct {
	raw    []byte
	plan   *change.Plan[model]
	recipe *recipe
	digest evidence.Digest
}

// Decode opens a single forward Firemon envelope without contacting a device.
func Decode(data []byte) (*Document, error) {
	d, err := Inspect(data)
	if err != nil {
		return nil, err
	}
	if err := d.CheckModel(); err != nil {
		return nil, err
	}
	return d, nil
}

// Inspect verifies the original envelope, including historical reviews whose
// policy model is too old for execution.
func Inspect(data []byte) (*Document, error) {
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
	if r.Binding != nil {
		if err := r.Binding.Validate(p.Target()); err != nil {
			return nil, err
		}
	}
	return &Document{raw: bytes.Clone(data), plan: p, recipe: r, digest: stamp.Digest}, nil
}

// Target returns the reviewed physical device.
func (d *Document) Target() device.Device { return d.plan.Target() }

// ObservationSource returns the reviewed source for post-deployment publication.
func (d *Document) ObservationSource() Source {
	if s := d.recipe.Source; s != (Source{}) {
		return s
	}
	if b := d.recipe.Binding; b != nil && b.Environment != "" {
		return Source{Environment: b.Environment, Member: b.Target.ID, View: b.Target.Labels["view"]}
	}
	return Source{}
}

// Digest identifies the exact approved envelope.
func (d *Document) Digest() evidence.Digest {
	if d == nil {
		return ""
	}
	return d.digest
}

// Vendor identifies the parser required by the reviewed plan.
func (d *Document) Vendor() firemon.Vendor { return d.recipe.Vendor }

// DeploymentProfile derives device behavior from the reviewed vendor. No
// transport capability or transaction boundary is trusted from the wire.
func (d *Document) DeploymentProfile() firemon.DeploymentProfile {
	if d == nil || d.recipe == nil {
		return firemon.DeploymentProfile{}
	}
	return platform.DeploymentFor(d.recipe.Vendor)
}

// ModelVersion reports the interpretation used when the plan was reviewed.
func (d *Document) ModelVersion() int {
	if d == nil || d.recipe == nil {
		return 0
	}
	return d.recipe.Model
}

// CheckModel requires a review under the current policy interpretation.
func (d *Document) CheckModel() error {
	if d == nil || d.plan == nil || d.recipe == nil || !d.digest.Valid() {
		return ErrReview
	}
	if model := d.ModelVersion(); model != firemon.ModelVersion {
		return fmt.Errorf("%w: reviewed with %d, current %d", ErrModelVersion, model, firemon.ModelVersion)
	}
	return nil
}

// RequireActive reports whether execution needs positive HA role evidence.
func (d *Document) RequireActive() bool { return d.recipe.Active }

// BypassedDenies returns the explicit rules bypassed by the reviewed traffic.
func (d *Document) BypassedDenies() []string { return slices.Clone(d.recipe.Bypassed) }

// Script returns the command and rollback sequences as reviewed, including device transaction boundaries.
func (d *Document) Script() change.Script { return d.plan.Script() }

// Baseline identifies the reviewed source configuration.
func (d *Document) Baseline() evidence.Digest { return d.plan.Baseline() }

// Expected identifies the configuration produced by the reviewed change.
func (d *Document) Expected() evidence.Digest { return d.recipe.Expected }

// Replay checks the baseline, intent at the execution instant, expected result and
// both transport command sequences before returning the proved plan for deployment.
func (d *Document) Replay(fw *firemon.Firewall, platform platform.Platform, at time.Time) (*design.Plan, design.Script, error) {
	return d.ReplayContext(context.Background(), fw, platform, at)
}

// ReplayContext reproduces the approved change against the baseline and honors cancellation.
func (d *Document) ReplayContext(ctx context.Context, fw *firemon.Firewall, platform platform.Platform, at time.Time) (*design.Plan, design.Script, error) {
	if err := d.CheckModel(); err != nil {
		return nil, design.Script{}, err
	}
	if fw == nil || at.IsZero() || evidence.Digest(fw.Fingerprint()) != d.Baseline() {
		return nil, design.Script{}, fmt.Errorf("%w: baseline or execution time", ErrReview)
	}
	p, s, err := d.recipe.prove(ctx, model{fw: fw, platform: platform}, at)
	if err != nil {
		return nil, design.Script{}, err
	}
	if !sameScript(platform.DeploymentScript(s), d.Script()) {
		return nil, design.Script{}, fmt.Errorf("%w: command or rollback differs", ErrReview)
	}
	return p, s, nil
}

// Bytes returns the original authenticated envelope without re-encoding its payload.
func (d *Document) Bytes() []byte { return bytes.Clone(d.raw) }

// CheckBinding checks the source attached locally to a portable approval.
func (d *Document) CheckBinding(b Binding) error {
	if err := b.Validate(d.Target()); err != nil {
		return err
	}
	if s := d.recipe.Source; s.Environment != "" && (s.Environment != b.Environment || s.Member != b.Target.ID || s.View != b.Target.Labels["view"]) {
		return ErrReview
	}
	if d.recipe.Binding != nil && !d.recipe.Binding.Equal(b) {
		return ErrReview
	}
	return nil
}

// ReviewedAt returns the instant the envelope was issued.
func (d *Document) ReviewedAt() time.Time { return d.plan.Meta().Created }
