package paloalto

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/netops/v2/parse"
)

// DefaultVirtualRouter is the PAN-OS virtual router present on every device.
const DefaultVirtualRouter = "default"

// VersionCommand reads the software version omitted by set-format output.
const VersionCommand = "show system info"

// WithVersion prepends only the first non-empty software version reported
// by VersionCommand. An unavailable version leaves the configuration intact.
func WithVersion(text, info string) string {
	for line := range strings.SplitSeq(info, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "sw-version:"); ok && strings.TrimSpace(v) != "" {
			return "sw-version: " + strings.TrimSpace(v) + "\n" + text
		}
	}
	return text
}

// ErrMultipleVirtualSystems reports a backup that needs a separate policy export per virtual system.
var ErrMultipleVirtualSystems = errors.New("paloalto: multiple virtual systems require separate configuration exports")

// Options configures a Parser. The zero value parses with UTC schedules
// and the default input limits.
type Options struct {
	// Location is the device time zone for schedules.
	Location *time.Location
	// Limits bounds the input size.
	Limits parse.Limits
	// Services is the predefined service book observed on the device. Its
	// entries replace those of DefaultServices with the same name; services
	// declared in the configuration take precedence over both.
	Services firemon.ServiceBook
	// Applications overrides entries of DefaultApplications.
	Applications firemon.ServiceBook
}

// Parser converts PAN-OS set-format configurations to firemon.Config. The
// zero value is ready to use.
type Parser struct {
	opts Options
}

// IsConfigLine recognizes the PAN-OS hierarchy in set output. Several
// network operating systems use "set" with a different command tree.
func IsConfigLine(line string) bool {
	path, ok := strings.CutPrefix(line, "set ")
	if !ok {
		return false
	}
	root, _, _ := strings.Cut(strings.TrimSpace(path), " ")
	switch root {
	case "deviceconfig", "rulebase", "shared", "vsys", "network", "zone", "address", "address-group",
		"service", "service-group", "schedule", "mgt-config", "device-group", "template", "external-list", "region",
		"application-group", "application-filter":
		return true
	}
	return false
}

// ConfigTimezone returns the declared time-zone name for the caller to validate.
// A line inside a quoted multiline value is part of the preceding command.
func ConfigTimezone(text string) string {
	var zone string
	var quoted bool
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		continuation := quoted
		if quoted || strings.HasPrefix(line, "set ") {
			if strings.Count(line, `"`)%2 != 0 {
				quoted = !quoted
			}
		}
		if rest, ok := strings.CutPrefix(line, "set deviceconfig system timezone "); ok && !continuation {
			zone = strings.Trim(strings.TrimSpace(rest), `"`)
		}
	}
	return zone
}

// New returns a parser with the given options.
func New(opts Options) *Parser {
	opts.Services = DefaultServices().With(opts.Services)
	opts.Applications = DefaultApplications().With(opts.Applications)
	return &Parser{opts: opts}
}

// Parse converts the set-format configuration text.
func (p *Parser) Parse(text string) (*firemon.Config, error) {
	return p.ParseContext(context.Background(), text)
}

// ParseContext parses one policy view. A multi-vsys backup has no single
// rule order or effective namespace and requires explicit view selection.
func (p *Parser) ParseContext(ctx context.Context, text string) (*firemon.Config, error) {
	views, err := p.parseViews(ctx, text, true)
	if err != nil {
		return nil, err
	}
	return views[0], nil
}

// ParseViewsContext returns independent read-only views of a backup in virtual
// system order. Each view sees the device-wide network and shared objects,
// with its own local declarations, security rules, NAT and zone bindings.
func (p *Parser) ParseViewsContext(ctx context.Context, text string) ([]*firemon.Config, error) {
	return p.parseViews(ctx, text, false)
}

func (p *Parser) parseViews(ctx context.Context, text string, single bool) ([]*firemon.Config, error) {
	content, err := parse.New(ctx, text, p.opts.Limits)
	if err != nil {
		return nil, fmt.Errorf("paloalto: %w", err)
	}
	stmts, strays, err := statements(ctx, content)
	if err != nil {
		return nil, err
	}
	// A statement's source line belongs to the original unfiltered export.
	// Record all local names first so shared/local precedence is independent of order.
	locals := map[string]map[firemon.ObjectRef]bool{}
	var systems []string
	for _, st := range stmts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name := st.virtualSystem()
		if name == "" {
			continue
		}
		if locals[name] == nil {
			if single && len(systems) > 0 {
				return nil, ErrMultipleVirtualSystems
			}
			locals[name] = make(map[firemon.ObjectRef]bool)
			systems = append(systems, name)
		}
		if ref, _, shared := st.object(); ref.Name != "" && !shared {
			locals[name][namespace(ref)] = true
		}
	}
	if len(systems) == 0 {
		systems = []string{"vsys1"}
	}
	slices.Sort(systems)
	book := p.opts.Services
	if book == nil {
		book = DefaultServices()
	}
	apps := p.applications()
	views := make([]*firemon.Config, 0, len(systems))
	for _, name := range systems {
		s := newState(cmp.Or(p.opts.Location, time.UTC))
		s.content, s.book = content, book
		cfg, err := s.parseView(ctx, name, locals[name], stmts, strays)
		if err != nil {
			return nil, err
		}
		cfg.Applications = apps.With(nil)
		views = append(views, cfg)
	}
	return views, nil
}

func (s *state) parseView(ctx context.Context, vsys string, local map[firemon.ObjectRef]bool, stmts []statement, strays []parse.Line) (*firemon.Config, error) {
	s.cfg.Declarations = &firemon.Declarations{VirtualSystem: cmp.Or(vsys, "vsys1")}
	var groups applicationGroups
	shared := make(map[firemon.ObjectRef]int)
	ports := make(map[string]servicePorts)
	badService := make(map[string]bool)
	for _, st := range stmts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if name := st.virtualSystem(); name != "" && name != vsys {
			continue
		}
		if groups.read(st) {
			continue
		}
		ref, attrs, inherited := st.object()
		if inherited && ref.Name != "" {
			shadowed := local[namespace(ref)]
			s.recordShared(shared, ports, badService, ref, attrs, st, shadowed)
			if shadowed {
				continue
			}
		}
		before := len(s.cfg.Diagnostics)
		s.dispatch(st)
		if ref.Name != "" && (len(s.cfg.Diagnostics) != before || omittedAttribute(ref, attrs)) {
			d := s.cfg.Declarations
			d.Unrestorable = append(d.Unrestorable, ref)
		}
		s.recordSource(st, ref)
	}
	for i := range s.cfg.Declarations.Shared {
		d := &s.cfg.Declarations.Shared[i]
		if sp, ok := ports[d.Name]; ok && d.Kind == firemon.ObjectKindService && !badService[d.Name] && !sp.dst.IsEmpty() {
			d.ServiceEntries = sp.entries()
		}
	}
	if vsys != "vsys1" {
		s.cfg.VirtualSystem = vsys
	}
	for _, l := range strays {
		// "show system info" saved with the configuration: "key: value"
		// lines; sw-version is the software version set output lacks.
		if key, value, ok := systemInfo(l.Text); ok {
			if key == "sw-version" {
				s.cfg.Version = value
			}
			continue
		}
		s.cfg.Diagnostics = append(s.cfg.Diagnostics, firemon.Diagnostic{Line: l.Number, Text: strings.TrimSpace(l.Text), Reason: "not a set statement"})
	}
	s.cfg.ApplicationGroups = groups.effective(s)
	cfg := s.finish()
	if err := s.checkRestoration(ctx); err != nil {
		return nil, err
	}
	return cfg, nil
}

// systemInfo reads a "key: value" line of "show system info".
func systemInfo(line string) (key, value string, ok bool) {
	key, value, ok = strings.Cut(strings.TrimSpace(line), ": ")
	if !ok || key == "" || strings.Trim(key, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
		return "", "", false
	}
	return key, strings.TrimSpace(value), true
}

// draft collects the attribute paths of one named rule in statement order.
type draft struct {
	name  string
	line  int
	attrs [][]string
}

// state accumulates one parse.
type state struct {
	content      *parse.Content
	routeLines   map[routeKey][]string
	cfg          *firemon.Config
	loc          *time.Location
	addresses    map[string]int // name -> index in cfg.Addresses
	groups       map[string]int
	services     map[string]int
	servicePorts map[string]servicePorts
	svcGroups    map[string]int
	schedules    map[string]int
	zones        map[string]int
	ifaces       map[string]int
	routes       map[routeKey]*firemon.Route
	routeKeys    []routeKey
	routeRefs    map[routeKey]routeRef
	ifaceVR      map[string]string
	ifaceRefs    map[string][]string // interface -> address object names used as its IP
	ipv6Enabled  map[string]bool
	ipv6Addrs    map[string][]ipv6Address
	hostBits     map[string]string   // address object -> unmasked ip-netmask value
	routeDrop    map[routeKey]string // static route key -> why it does not forward
	external     map[string]string   // external list or region name -> its kind
	security     *rulebook
	nat          *rulebook
	pbf          *rulebook
	others       map[string]*rulebook // qos, dos: only their object references matter
	book         firemon.ServiceBook
}

func newState(loc *time.Location) *state {
	return &state{
		cfg: &firemon.Config{
			Vendor:   firemon.VendorPaloAlto,
			Location: loc,
			TimeZone: loc.String(),
			Semantics: firemon.Semantics{
				PolicyDestination:    firemon.AddressStageOriginal,
				IntrazoneAction:      firemon.ActionPermit,
				InterzoneAction:      firemon.ActionDeny,
				DefaultVirtualRouter: DefaultVirtualRouter,
				StaticRouteDistance:  10,
				NATOrder:             firemon.NATOrderSingle,
				PortServicesOnly:     true,
				IPv4InIPv6Selectors:  true,
				DeviceResolvedFQDN:   true,
				KnownUser:            "known-user",
				UnknownUser:          "unknown",
			},
		},
		loc:          loc,
		addresses:    map[string]int{},
		groups:       map[string]int{},
		services:     map[string]int{},
		servicePorts: map[string]servicePorts{},
		svcGroups:    map[string]int{},
		schedules:    map[string]int{},
		zones:        map[string]int{},
		ifaces:       map[string]int{},
		routes:       map[routeKey]*firemon.Route{},
		routeRefs:    map[routeKey]routeRef{},
		ifaceVR:      map[string]string{},
		ifaceRefs:    map[string][]string{},
		ipv6Enabled:  map[string]bool{},
		ipv6Addrs:    map[string][]ipv6Address{},
		hostBits:     map[string]string{},
		routeDrop:    map[routeKey]string{},
		external:     map[string]string{},
		security:     newRulebook(),
		nat:          newRulebook(),
		pbf:          newRulebook(),
		others:       map[string]*rulebook{},
		routeLines:   map[routeKey][]string{},
	}
}

// dispatch routes one statement by its leading path. Objects under
// "shared" are visible to the vsys; a vsys object of the same name shadows
// the shared one.
func (s *state) dispatch(st statement) {
	if len(st.words) < 3 {
		return // empty containers such as "set shared service"
	}
	p := &path{words: st.words}
	head := p.next()
	switch head {
	case "shared":
		head = p.next()
	case "vsys":
		p.next() // the parser checked this is a single virtual system
		head = p.next()
	}
	switch head {
	case "address":
		s.address(p, st)
	case "address-group":
		s.addressGroup(p, st)
	case "service":
		s.service(p, st)
	case "service-group":
		s.serviceGroup(p, st)
	case "schedule":
		s.schedule(p, st)
	case "zone":
		s.zone(p, st)
	case "network":
		s.network(p, st)
	case "rulebase":
		s.rulebase(p, st)
	case "deviceconfig":
		s.deviceConfig(p, st)
	case "external-list", "region":
		// Contents the device fetches or knows by country: named here so
		// that rules using them say what they match.
		s.external[p.next()] = head
	case "pre-rulebase", "post-rulebase":
		s.diagnoseImpact(st, "Panorama policy scope is not supported", firemon.DiagnosticPolicy)
	case "device-group":
		p.next() // group name
		switch p.next() {
		case "pre-rulebase", "post-rulebase", "devices", "parent-dg", "":
			s.diagnoseImpact(st, "Panorama policy scope is not supported", firemon.DiagnosticPolicy)
		default:
			s.diagnose(st, "Panorama scope is not supported")
		}
	case "template", "template-stack":
		s.diagnoseImpact(st, "Panorama forwarding scope is not supported", firemon.DiagnosticForwarding)
	}
}

func (s *state) deviceConfig(p *path, st statement) {
	section, key := p.next(), p.next()
	switch {
	case section == "system" && key == "hostname":
		s.cfg.Hostname = p.scalar()
	case section == "high-availability" && key == "enabled":
		s.cfg.HAEnabled = p.scalar() == "yes"
	case section == "system":
		if key == "panorama" && p.next() == "local-panorama" {
			key = p.next()
		}
		if (key == "panorama-server" || key == "panorama-server-2") && p.scalar() != "" {
			s.diagnoseImpact(st, "effective policy on a Panorama-managed firewall is unconfirmed", firemon.DiagnosticPolicy)
		}
	}
}

// finish resolves deferred references and assembles the configuration.
func (s *state) finish() *firemon.Config {
	// A local declaration can shadow a complete shared address. Tags and
	// descriptions may precede its value, but cannot establish an empty set.
	for i := range s.cfg.Addresses {
		a := &s.cfg.Addresses[i]
		if len(a.Entries) == 0 && len(a.Invalid) == 0 {
			a.Invalid = []string{"missing address value"}
		}
	}
	for i := range s.cfg.Services {
		svc := &s.cfg.Services[i]
		ports := s.servicePorts[svc.Name]
		if len(svc.Invalid) > 0 {
			continue // a malformed source restriction must not default to any
		}
		if ports.dst.IsEmpty() {
			svc.Invalid = append(svc.Invalid, "missing destination port")
			continue
		}
		svc.Entries = ports.entries()
	}
	s.cfg.Services = append(s.cfg.Services, s.book.Services(func(name string) bool {
		_, isService := s.services[name]
		_, isGroup := s.svcGroups[name]
		return isService || isGroup
	})...)
	s.bindInterfaces()
	s.flushRoutes()
	s.buildSecurityRules()
	s.buildNATRules()
	s.buildPBF()
	s.externalUses()
	return s.cfg
}

func (s *state) diagnose(st statement, reason string) {
	s.diagnoseImpact(st, reason, firemon.DiagnosticObject)
}

func (s *state) diagnoseImpact(st statement, reason string, impact firemon.DiagnosticImpact) {
	parts := make([]string, 0, len(st.words))
	for _, w := range st.words {
		if w.isSet {
			parts = append(parts, "[ "+strings.Join(w.list, " ")+" ]")
		} else {
			parts = append(parts, w.text)
		}
	}
	text := strings.Join(parts, " ")
	if len(text) > 160 {
		text = text[:160]
	}
	s.cfg.Diagnostics = append(s.cfg.Diagnostics, firemon.Diagnostic{Line: st.first, Text: "set " + text, Reason: reason, Impact: impact})
}

// rulebook keeps rule drafts in first-appearance order.
type rulebook struct {
	index  map[string]int
	drafts []draft
}

func newRulebook() *rulebook { return &rulebook{index: map[string]int{}} }

func (b *rulebook) add(name string, line int, attr []string) {
	i, ok := b.index[name]
	if !ok {
		i = len(b.drafts)
		b.index[name] = i
		b.drafts = append(b.drafts, draft{name: name, line: line})
	}
	b.drafts[i].attrs = append(b.drafts[i].attrs, slices.Clone(attr))
}

// applications returns the effective application book; the zero Parser
// uses the default.
func (p *Parser) applications() firemon.ServiceBook {
	if p == nil || p.opts.Applications == nil {
		return DefaultApplications()
	}
	return p.opts.Applications
}

// Capabilities describes what PAN-OS configurations express.
func Capabilities() firemon.Capabilities {
	return firemon.Capabilities{
		LogForwarding:   true,
		NegateAddresses: true, NATZones: true, RuleTypes: true, ApplicationDefault: true, DynamicAddressGroups: true,
		DiscardRoutes: true, MinuteSchedules: true, PerRulePolicyRouteID: pbfPolicyID, PolicyRouteActions: true, SymmetricReturn: true,
		ApplicationAlias: applicationAlias, ServiceApplication: serviceApplication, MaxNameLength: maxNameLength,
	}
}
