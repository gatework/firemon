package paloalto

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/netops/parse"
)

// DefaultVirtualRouter is the PAN-OS virtual router present on every device.
const DefaultVirtualRouter = "default"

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
		"service", "service-group", "schedule", "mgt-config", "device-group", "template", "external-list", "region":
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

// ParseContext parses the configuration until completion or cancellation.
func (p *Parser) ParseContext(ctx context.Context, text string) (*firemon.Config, error) {
	content, err := parse.New(ctx, text, p.opts.Limits)
	if err != nil {
		return nil, fmt.Errorf("paloalto: %w", err)
	}
	loc := time.UTC
	if p.opts.Location != nil {
		loc = p.opts.Location
	}
	s := newState(loc)
	s.book = DefaultServices()
	if p.opts.Services != nil {
		s.book = p.opts.Services
	}
	stmts, strays, err := statements(ctx, content)
	if err != nil {
		return nil, err
	}
	var vsys string
	for _, st := range stmts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if name := st.virtualSystem(); name != "" {
			if vsys != "" && vsys != name {
				return nil, ErrMultipleVirtualSystems
			}
			vsys = name
		}
		s.dispatch(st)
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
	cfg := s.finish()
	cfg.Applications = p.applications()
	recordSource(cfg, content, stmts)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// recordSource keeps the set statements that define addresses, services,
// schedules and security rules, as the device wrote them.
func recordSource(cfg *firemon.Config, content *parse.Content, stmts []statement) {
	raw := map[int]string{}
	for _, l := range content.Lines() {
		raw[l.Number] = strings.TrimRight(l.Raw, "\r\n")
	}
	kinds := map[string]string{
		"address": firemon.SourceAddress, "address-group": firemon.SourceAddressGroup, "service": firemon.SourceService,
		"service-group": firemon.SourceServiceGroup, "schedule": firemon.SourceSchedule,
	}
	for _, st := range stmts {
		w := st.words
		if len(w) > 0 && w[0].text == "shared" {
			w = w[1:]
		} else if len(w) > 1 && w[0].text == "vsys" {
			w = w[2:]
		}
		kind, name := "", ""
		switch {
		case len(w) >= 2 && kinds[w[0].text] != "":
			kind, name = kinds[w[0].text], w[1].text
		case len(w) >= 4 && w[0].text == "rulebase" && w[1].text == "security" && w[2].text == "rules":
			kind, name = firemon.SourceRule, w[3].text
		case len(w) >= 4 && w[0].text == "rulebase" && w[1].text == "nat" && w[2].text == "rules":
			kind, name = firemon.SourceNAT, w[3].text
		}
		if kind == "" || name == "" {
			continue
		}
		for n := st.first; n <= st.last; n++ {
			if text, ok := raw[n]; ok {
				cfg.AddSource(kind, name, text)
			}
		}
	}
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
	scope        string               // "shared" or "vsys" for the statement being read
	owners       map[string]string    // kind:name -> scope that defined it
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
		owners:       map[string]string{},
	}
}

// claim decides whether a statement about object kind:name from the current
// scope applies. A vsys object shadows a shared object of the same name:
// the first vsys statement reports that the shared definition must be
// discarded, and later shared statements are ignored.
func (s *state) claim(kind, name string) (apply, reset bool) {
	key := kind + ":" + name
	owner, ok := s.owners[key]
	switch {
	case !ok:
		s.owners[key] = s.scope
		return true, false
	case owner == s.scope:
		return true, false
	case owner == "shared": // vsys shadows shared
		s.owners[key] = s.scope
		return true, true
	default: // shared statement for a name the vsys defines
		return false, false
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
	s.scope = "vsys"
	switch head {
	case "shared":
		s.scope = "shared"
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
		s.zone(p)
	case "network":
		s.network(p, st)
	case "rulebase":
		s.rulebase(p, st)
	case "deviceconfig":
		section, key := p.next(), p.next()
		switch {
		case section == "system" && key == "hostname":
			s.cfg.Hostname = p.scalar()
		case section == "high-availability" && key == "enabled":
			s.cfg.HAEnabled = p.scalar() == "yes"
		}
	case "external-list", "region":
		// Contents the device fetches or knows by country: named here so
		// that rules using them say what they match.
		s.external[p.next()] = head
	case "device-group", "template":
		s.diagnose(st, "Panorama scope is not supported")
	}
}

// finish resolves deferred references and assembles the configuration.
func (s *state) finish() *firemon.Config {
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
	s.cfg.Diagnostics = append(s.cfg.Diagnostics, firemon.Diagnostic{Line: st.first, Text: "set " + text, Reason: reason})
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
		NegateAddresses: true, NATZones: true, RuleTypes: true, ApplicationDefault: true, DynamicAddressGroups: true,
		DiscardRoutes: true, MinuteSchedules: true, PerRulePolicyRouteID: pbfPolicyID, SymmetricReturn: true,
		ApplicationAlias: applicationAlias, ServiceApplication: serviceApplication, MaxNameLength: maxNameLength,
	}
}
