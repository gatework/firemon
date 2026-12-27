package migrate

import (
	"cmp"
	"context"
	"errors"
	"fmt"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
)

// ErrSameVendor reports a translation to the source's own vendor.
var ErrSameVendor = errors.New("migrate: source and target are the same vendor")

// ErrZoneMapping reports a zone mapping that cannot preserve default policy.
var ErrZoneMapping = errors.New("migrate: incompatible zone mapping")

// translator holds the state of one translation.
type translator struct {
	src     *firemon.Config
	fw      *firemon.Firewall // the compiled source
	t       Target
	caps    firemon.Capabilities
	m       Mapping
	names   *namer
	out     *firemon.Config
	items   []Item
	review  []ReviewIssue
	changes changeSet
	// zoneNames and zoneAliases track source zones merged by the mapping.
	zoneNames   []string
	zoneAliases [][2]string
	// broken names source objects (address or service namespace) the
	// target cannot express; rules that use them are disabled.
	broken map[namespace]map[string]string
	// scheduleLoss records changed time boundaries that also affect rules.
	scheduleLoss map[string]string
	// disabledDenies are the deny rules carried over disabled.
	disabledDenies []string
	disabledNATs   []string
	routers        []string // source routing tables used to prove NAT scope
}

// changeSet keeps changes by kind so the plan lists them in dependency
// order whatever order they were found in.
type changeSet struct {
	network, schedules, addresses, groups, services, svcGroups, pbr, rules, nat []design.Change
}

func (c changeSet) all() []design.Change {
	var out []design.Change
	for _, part := range [][]design.Change{c.network, c.schedules, c.addresses, c.groups, c.services, c.svcGroups, c.pbr, c.rules, c.nat} {
		out = append(out, part...)
	}
	return out
}

// Translate translates src into a configuration for the target.
func Translate(src *firemon.Config, m Mapping, t Target) (Result, error) {
	fw, err := firemon.Compile(src)
	if err != nil {
		return Result{}, fmt.Errorf("migrate: source: %w", err)
	}
	// Existing callers can replace or omit Parse to control the readback.
	t.ParseContext = nil
	return translate(context.Background(), src, fw, m, t)
}

// TranslateContext translates an already compiled source and stops on cancellation.
func TranslateContext(ctx context.Context, fw *firemon.Firewall, m Mapping, t Target) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if fw == nil {
		return Result{}, fmt.Errorf("migrate: source: %w", firemon.ErrInvalidConfig)
	}
	return translate(ctx, fw.Config(), fw, m, t)
}

func translate(ctx context.Context, src *firemon.Config, fw *firemon.Firewall, m Mapping, t Target) (Result, error) {
	if src.Vendor == t.Vendor {
		return Result{}, ErrSameVendor
	}
	if err := m.Validate(); err != nil {
		return Result{}, err
	}
	tr := &translator{
		src: src, fw: fw, t: t, caps: t.Capabilities, m: m, names: newNamer(t),
		out:    &firemon.Config{Vendor: t.Vendor, Semantics: t.Semantics, Location: src.Location, TimeZone: src.TimeZone, TimeZoneFallback: src.TimeZoneFallback, Hostname: src.Hostname},
		broken: map[namespace]map[string]string{},
	}
	for _, name := range t.Services.Names() {
		tr.names.reserve(nsService, name)
	}
	if err := tr.checkZoneMapping(); err != nil {
		return Result{}, err
	}
	tr.network()
	tr.schedules()
	tr.addresses()
	tr.services()
	if err := tr.rules(ctx); err != nil {
		return Result{}, err
	}
	tr.defaults()
	tr.nat()
	tr.policyRoutes()
	tr.omissions()
	tr.declarationLosses()
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	tr.out.Services = append(tr.out.Services, t.Services.Services(func(name string) bool { return tr.declared(name) })...)
	expected, err := firemon.Compile(tr.out)
	if err != nil {
		return Result{}, fmt.Errorf("migrate: target: %w", err)
	}
	res := Result{
		Config: tr.out,
		Plan:   &design.Plan{Kind: design.PlanKindMigration, Status: design.StatusChange, Changes: tr.changes.all()},
		Items:  tr.items,

		DisabledDenies: tr.disabledDenies,
		DisabledNATs:   tr.disabledNATs,
	}
	if err := tr.readback(ctx, &res, expected); err != nil {
		return Result{}, err
	}
	tr.reviewTranslation(&res)
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	return res, nil
}

// omissions accounts for constructs which never became a translated item.
func (tr *translator) omissions() {
	seen := make(map[string]bool)
	if tr.src.HAEnabled {
		const reason = "configure high availability for the destination device and peer"
		tr.item(ItemKindExternal, "HA", FidelityUntranslatable, reason)
		tr.requireReview(ReviewHA, ItemKindExternal, "HA", reason)
	}
	add := func(site firemon.UseSite, id string) {
		if (site == firemon.UseSiteQoS || site == firemon.UseSiteOther) && !seen[id] {
			seen[id] = true
			const reason = "the source construct is not translated"
			tr.item(ItemKindExternal, id, FidelityUntranslatable, reason)
			tr.requireReview(ReviewExternalPolicy, ItemKindExternal, id, reason)
		}
	}
	for _, construct := range tr.src.ExternalConstructs {
		add(construct.Site, construct.ID)
	}
	for _, use := range tr.src.ExternalUses {
		add(use.Site, use.ID)
	}
	for i, d := range tr.src.Diagnostics {
		source := fmt.Sprintf("diagnostic %d", i+1)
		if d.Line > 0 {
			source = fmt.Sprintf("line %d", d.Line)
		}
		tr.item(ItemKindExternal, source, FidelityUntranslatable, d.Reason)
		if d.Impact != firemon.DiagnosticInformational {
			tr.requireReview(ReviewSourceEvidence, ItemKindExternal, source, d.Reason)
		}
	}
}

func (tr *translator) item(kind ItemKind, source string, f Fidelity, reason string, targets ...string) {
	tr.items = append(tr.items, Item{Kind: kind, Source: source, Target: targets, Fidelity: f, Reason: reason})
}

// markBroken records an object the target cannot express.
func (tr *translator) markBroken(ns namespace, name, reason string) {
	if tr.broken[ns] == nil {
		tr.broken[ns] = map[string]string{}
	}
	tr.broken[ns][name] = reason
}

func (tr *translator) declared(name string) bool {
	for _, s := range tr.out.Services {
		if s.Name == name {
			return true
		}
	}
	for _, g := range tr.out.ServiceGroups {
		if g.Name == name {
			return true
		}
	}
	return false
}

// mapped returns the mapping of name, or name itself.
func mapped(m map[string]string, name string) string { return cmp.Or(m[name], name) }
