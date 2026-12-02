package hillstone

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/netops/parse"
)

// DefaultVirtualRouter is the StoneOS routing context of layer-3 zones that
// do not name one.
const DefaultVirtualRouter = "trust-vr"

// IsConfigLine recognizes the version banner and top-level StoneOS commands
// that identify a running configuration in a mixed backup directory.
func IsConfigLine(line string) bool {
	return strings.HasPrefix(line, "Version 5.") || strings.HasPrefix(line, "StoneOS ") ||
		strings.HasPrefix(line, "ip vrouter ") || strings.HasPrefix(line, "rule id ")
}

// Options configures a Parser. The zero value parses with UTC schedules
// and the default input limits.
type Options struct {
	// Location is the device time zone for schedules and rule windows.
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

// Parser converts StoneOS running configurations to firemon.Config.
// The zero value is ready to use.
type Parser struct {
	opts Options
}

// New returns a parser with the given options.
func New(opts Options) *Parser {
	opts.Services = DefaultServices().With(opts.Services)
	opts.Applications = DefaultApplications().With(opts.Applications)
	return &Parser{opts: opts}
}

// Parse converts the text of "show configuration running".
func (p *Parser) Parse(text string) (*firemon.Config, error) {
	return p.ParseContext(context.Background(), text)
}

// ParseContext parses the configuration until completion or cancellation.
func (p *Parser) ParseContext(ctx context.Context, text string) (*firemon.Config, error) {
	content, err := parse.New(ctx, text, p.opts.Limits)
	if err != nil {
		return nil, fmt.Errorf("hillstone: %w", err)
	}
	s := newState(content, p.location())
	s.book = p.book()
	blocks, err := segment(ctx, content)
	if err != nil {
		return nil, err
	}
	for _, b := range blocks {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s.dispatch(b)
	}
	cfg := s.finish()
	recordSource(cfg, blocks)
	cfg.Applications = p.applications()
	cfg.ApplicationGroups = DefaultApplicationGroups()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// book returns the effective service book; the zero Parser uses the default.
func (p *Parser) book() firemon.ServiceBook {
	if p == nil || p.opts.Services == nil {
		return DefaultServices()
	}
	return p.opts.Services
}

func (p *Parser) location() *time.Location {
	if p == nil || p.opts.Location == nil {
		return time.UTC
	}
	return p.opts.Location
}

// state accumulates one parse.
type state struct {
	cfg       *firemon.Config
	cursor    *parse.Cursor
	loc       *time.Location
	addresses *catalog[addressDraft]
	services  *catalog[firemon.Service]
	groups    *catalog[firemon.ServiceGroup]
	schedules *catalog[firemon.Schedule]
	zones     *catalog[firemon.Zone]
	ifaces    *catalog[firemon.Interface]
	routers   *catalog[firemon.VirtualRouter]
	ruleIndex map[string]int
	ruleGroup map[string]string // aggregate rule id -> group name
	book      firemon.ServiceBook
	// place is the placement keyword of the NAT rule being read ("top",
	// "before ID", "after ID"); it appears in commands, never in a running
	// configuration, which lists rules in order.
	place string
}

func newState(content *parse.Content, loc *time.Location) *state {
	return &state{
		cfg: &firemon.Config{
			Vendor:   firemon.VendorHillstone,
			Location: loc,
			TimeZone: loc.String(),
			Semantics: firemon.Semantics{
				PolicyDestination:    firemon.AddressStageTranslated,
				IntrazoneAction:      firemon.ActionDeny,
				InterzoneAction:      firemon.ActionDeny,
				DefaultVirtualRouter: DefaultVirtualRouter,
				StaticRouteDistance:  1,
				NumericRuleIDs:       true,
				NATOrder:             firemon.NATOrderSeparate,
				StaticNATFirst:       true,
			},
		},
		cursor:    content.Cursor(),
		loc:       loc,
		addresses: newCatalog[addressDraft](),
		services:  newCatalog[firemon.Service](),
		groups:    newCatalog[firemon.ServiceGroup](),
		schedules: newCatalog[firemon.Schedule](),
		zones:     newCatalog[firemon.Zone](),
		ifaces:    newCatalog[firemon.Interface](),
		routers:   newCatalog[firemon.VirtualRouter](),
		ruleIndex: map[string]int{},
		ruleGroup: map[string]string{},
	}
}

func (s *state) dispatch(b block) {
	words := newWords(b.head.Text)
	switch kw := words.next(); kw {
	case "Version":
		s.cfg.Version = words.rest()
	case "hostname":
		s.cfg.Hostname = words.next()
	case "ha":
		if words.next() == "cluster" {
			if _, err := strconv.ParseUint(words.next(), 10, 32); err == nil {
				s.cfg.HAEnabled = true
			}
		}
	case "address":
		s.address(b, words)
	case "service":
		s.service(b, words)
	case "servgroup":
		s.serviceGroup(b, words)
	case "schedule":
		s.schedule(b, words)
	case "zone":
		s.zone(b, words)
	case "interface":
		s.iface(b, words)
	case "ip":
		if words.next() != "vrouter" {
			break // ip name-server and similar global settings
		}
		s.vrouter(b, words)
	case "rule":
		s.rule(b, words)
	case "policy":
		s.policy(b, words)
	case "pbr-policy":
		s.pbrPolicy(b, words)
	case "qos-engine":
		s.qosEngine(b)
	case "no":
		s.undo(words)
	case "policy-global":
		if containsRule(b) {
			s.policy(b, words) // rules nested in the global policy block
		} else {
			s.markRange(b.head.Number, b.last)
		}
	}
	s.markHead(b)
	if !isPolicySection(b.keyword()) {
		s.markRange(b.head.Number, b.last)
	}
}

// finish assembles the configuration and reports unrecognized lines.
func (s *state) finish() *firemon.Config {
	cfg := s.cfg
	for _, a := range s.addresses.items() {
		if a.isGroup() {
			cfg.AddressGroups = append(cfg.AddressGroups, a.group())
		} else {
			cfg.Addresses = append(cfg.Addresses, a.address())
		}
	}
	cfg.Addresses = append(cfg.Addresses, builtinAddresses(s.addresses)...)
	cfg.Services = append(s.services.items(), s.book.Services(func(name string) bool {
		return s.services.has(name) || s.groups.has(name)
	})...)
	cfg.ServiceGroups = s.groups.items()
	cfg.Schedules = s.schedules.items()
	cfg.VirtualRouters = s.routers.items()
	cfg.Zones = s.zones.items()
	cfg.Interfaces = s.interfaceVRs()
	for line := range s.cursor.Unparsed() {
		if !isBlank(line.Text) && line.Text != "exit" && !strings.HasPrefix(line.Text, "#") {
			cfg.Diagnostics = append(cfg.Diagnostics, firemon.Diagnostic{Line: line.Number, Text: strings.TrimSpace(line.Text), Reason: "unrecognized"})
		}
	}
	return cfg
}

// interfaceVRs assigns every interface the virtual router of its zone.
func (s *state) interfaceVRs() []firemon.Interface {
	out := s.ifaces.items()
	for i := range out {
		if z, ok := s.zones.get(out[i].Zone); ok {
			out[i].VirtualRouter = z.VirtualRouter
		}
	}
	return out
}

func (s *state) markHead(b block) { _ = s.cursor.Mark(b.head.Number, b.head.Number) }

func (s *state) mark(l parse.Line) { _ = s.cursor.Mark(l.Number, l.Number) }

func (s *state) markRange(first, last int) { _ = s.cursor.Mark(first, last) }

func (s *state) diagnose(l parse.Line, reason string) {
	s.mark(l)
	s.cfg.Diagnostics = append(s.cfg.Diagnostics, firemon.Diagnostic{Line: l.Number, Text: strings.TrimSpace(l.Text), Reason: reason})
}

// catalog keeps named items in first-declaration order and merges repeated
// declarations into the first one.
type catalog[T any] struct {
	index map[string]int
	list  []T
}

func newCatalog[T any]() *catalog[T] { return &catalog[T]{index: map[string]int{}} }

// upsert returns the item named name, creating it with init when missing.
func (c *catalog[T]) upsert(name string, init func() T) *T {
	if i, ok := c.index[name]; ok {
		return &c.list[i]
	}
	c.index[name] = len(c.list)
	c.list = append(c.list, init())
	return &c.list[len(c.list)-1]
}

func (c *catalog[T]) get(name string) (T, bool) {
	i, ok := c.index[name]
	if !ok {
		var zero T
		return zero, false
	}
	return c.list[i], true
}

func (c *catalog[T]) has(name string) bool {
	_, ok := c.index[name]
	return ok
}

func (c *catalog[T]) items() []T { return slices.Clone(c.list) }

// remove deletes an item, as a "no" command does on the device.
func (c *catalog[T]) remove(name string) {
	i, ok := c.index[name]
	if !ok {
		return
	}
	c.list = slices.Delete(c.list, i, i+1)
	delete(c.index, name)
	for n, j := range c.index {
		if j > i {
			c.index[n] = j - 1
		}
	}
}

// isPolicySection reports whether unrecognized lines of a block with this
// keyword are reported as diagnostics.
func isPolicySection(keyword string) bool {
	switch keyword {
	case "address", "service", "servgroup", "schedule", "zone", "interface", "ip", "rule", "policy", "policy-global", "pbr-policy":
		return true
	default:
		return false
	}
}

func containsRule(b block) bool {
	for _, l := range b.body {
		if strings.HasPrefix(strings.TrimSpace(l.Text), "rule ") {
			return true
		}
	}
	return false
}

// applications returns the effective application book; the zero Parser
// uses the default.
func (p *Parser) applications() firemon.ServiceBook {
	if p == nil || p.opts.Applications == nil {
		return DefaultApplications()
	}
	return p.opts.Applications
}

// undo applies a top-level "no" command that removes a rule or an object.
// Running configurations never hold them; deployment commands do, and
// reading them back as the device would lets tests check a cleanup.
func (s *state) undo(w *words) {
	switch kw := w.next(); kw {
	case "rule":
		if w.next() != "id" {
			return
		}
		id := w.next()
		s.dropRule(id)
		s.dropGroup(id)
	case "address":
		s.addresses.remove(w.next())
	case "service":
		s.services.remove(w.next())
	case "servgroup":
		s.groups.remove(w.next())
	case "schedule":
		s.schedules.remove(w.next())
	}
}

// Capabilities describes what StoneOS configurations express.
func Capabilities() firemon.Capabilities {
	return firemon.Capabilities{
		ExcludeEntries: true, MixedAddressObjects: true, GroupEntries: true, WildcardFQDN: true,
		MultiProtocolServices: true, RuleWindows: true, InlineServices: true, InlineFQDN: true, LogDeny: true,
		MonthlySchedules: true, ApplicationAlias: applicationAlias, MaxNameLength: 95,
	}
}

// recordSource keeps the text of the blocks that define addresses,
// services, schedules and rules, as the device wrote them. The running
// configuration declares objects first with an empty block, then defines
// them: an empty block is kept only for an object nothing else defines.
func recordSource(cfg *firemon.Config, blocks []block) {
	type text struct {
		kind, name string
		lines      []string
		empty      bool
	}
	var all []text
	defined := map[string]bool{}
	for _, b := range blocks {
		w := newWords(b.head.Text)
		kind := ""
		var name string
		switch w.next() {
		case "address":
			kind, name = firemon.SourceAddress, w.next()
		case "service":
			kind, name = firemon.SourceService, w.next()
		case "servgroup":
			kind, name = firemon.SourceServiceGroup, w.next()
		case "schedule":
			kind, name = firemon.SourceSchedule, w.next()
		case "rule":
			if w.next() == "id" {
				kind, name = firemon.SourceRule, w.next()
			}
		}
		if kind == "" || name == "" {
			continue
		}
		lines := []string{strings.TrimRight(b.head.Raw, "\r\n")}
		for _, l := range b.body {
			lines = append(lines, strings.TrimRight(l.Raw, "\r\n"))
		}
		if b.last != b.head.Number {
			lines = append(lines, "exit")
		}
		empty := len(b.body) == 0
		if !empty {
			defined[firemon.SourceKey(kind, name)] = true
		}
		all = append(all, text{kind: kind, name: name, lines: lines, empty: empty})
	}
	for _, t := range all {
		if t.empty && defined[firemon.SourceKey(t.kind, t.name)] {
			continue
		}
		cfg.AddSource(t.kind, t.name, t.lines...)
	}
}
