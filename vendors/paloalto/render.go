package paloalto

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/traffic"
)

// Renderer writes design plans as PAN-OS set commands.
type Renderer struct{}

// ErrChangeVirtualSystem reports an unqualified change outside the default policy namespace.
var ErrChangeVirtualSystem = errors.New("paloalto: change commands require the default virtual system")

// Render returns the commands of plan's changes and their rollback.
func (Renderer) Render(plan *design.Plan) (design.Script, error) {
	if plan.VirtualSystem != "" && len(plan.Changes) != 0 {
		return design.Script{}, fmt.Errorf("%w: %q", ErrChangeVirtualSystem, plan.VirtualSystem)
	}
	var s design.Script
	var rollback [][]string
	for _, ch := range plan.Changes {
		var do, undo []string
		var err error
		switch c := ch.(type) {
		case design.AddAddress:
			do, err = renderAddress(c.Address)
			undo = []string{"delete address " + name(c.Address.Name)}
		case design.AddService:
			do, err = renderService(c.Service)
			undo = []string{"delete service " + name(c.Service.Name)}
		case design.AddAddressGroup:
			do, err = renderAddressGroup(c.Group)
			undo = []string{"delete address-group " + name(c.Group.Name)}
		case design.AddServiceGroup:
			do = renderServiceGroup(c.Group)
			undo = []string{"delete service-group " + name(c.Group.Name)}
		case design.ExtendRule:
			do, undo, err = renderExtend(c)
		case design.AddRule:
			do, err = renderRule(c)
			undo = []string{"delete rulebase security rules " + name(c.Rule.ID)}
		case design.AddNAT:
			do, err = renderNAT(c)
			undo = []string{"delete rulebase nat rules " + name(c.Rule.ID)}
		default:
			var ok bool
			if do, undo, ok, err = renderCleanup(ch); !ok {
				if do, undo, ok, err = renderNetwork(ch); !ok {
					err = fmt.Errorf("paloalto: unsupported change %T", ch)
				}
			}
		}
		if err != nil {
			return design.Script{}, err
		}
		s.Commands = append(s.Commands, do...)
		rollback = append(rollback, undo)
	}
	slices.Reverse(rollback)
	s.Rollback = slices.Concat(rollback...)
	return s, nil
}

func renderAddress(a firemon.Address) ([]string, error) {
	if len(a.Entries) != 1 {
		return nil, fmt.Errorf("paloalto: address %q must have exactly one entry", a.Name)
	}
	e := a.Entries[0]
	p := "set address " + name(a.Name)
	var line string
	switch e.Kind {
	case firemon.AddressKindPrefix:
		line = p + " ip-netmask " + e.Prefix.String()
	case firemon.AddressKindRange:
		line = p + " ip-range " + e.From.String() + "-" + e.To.String()
	case firemon.AddressKindFQDN:
		line = p + " fqdn " + e.FQDN
	case firemon.AddressKindUnset:
		return nil, fmt.Errorf("paloalto: address %q has no value", a.Name)
	}
	return append([]string{line}, describe(p, a.Description, a.Tags)...), nil
}

// describe writes the restorable metadata of a native definition.
func describe(prefix, description string, tags []string) []string {
	var out []string
	if description != "" {
		out = append(out, prefix+" description "+strconv.Quote(description))
	}
	if len(tags) > 0 {
		out = append(out, prefix+" tag "+bracket(tags))
	}
	return out
}

func renderService(svc firemon.Service) ([]string, error) {
	if len(svc.Entries) == 0 || len(svc.Invalid) > 0 {
		return nil, fmt.Errorf("paloalto: service %q has no complete port definition", svc.Name)
	}
	proto := svc.Entries[0].Protocol
	var src, dst []traffic.PortRange
	var match, source, destination traffic.ServiceSet
	for _, e := range svc.Entries {
		if e.AnyProtocol || !proto.HasPorts() || e.Protocol != proto || e.Set().IsEmpty() {
			return nil, fmt.Errorf("paloalto: service %q: only one TCP, UDP or SCTP port set per service", svc.Name)
		}
		src, dst = append(src, e.Src), append(dst, e.Dst)
		match = match.Union(e.Set())
		source = source.Union(traffic.NewService(proto, e.Src, traffic.AnyPort()))
		destination = destination.Union(traffic.PortService(proto, e.Dst))
	}
	if !source.Intersect(destination).Equal(match) {
		return nil, fmt.Errorf("paloalto: service %q needs different destinations for different source ports", svc.Name)
	}
	prefix := "set service " + name(svc.Name)
	protocol := prefix + " protocol " + proto.String()
	out := []string{protocol + " port " + portListText(traffic.NewPortSet(dst...))}
	if ports := traffic.NewPortSet(src...); !ports.IsAll() {
		out = append(out, protocol+" source-port "+portListText(ports))
	}
	return append(out, describe(prefix, svc.Description, svc.Tags)...), nil
}

func renderExtend(c design.ExtendRule) (do, undo []string, err error) {
	attr := map[design.Field]string{design.FieldSource: "source", design.FieldDestination: "destination", design.FieldService: "service"}[c.Field]
	if attr == "" {
		return nil, nil, fmt.Errorf("paloalto: extend rule %s: field %s", c.RuleID, c.Field)
	}
	prefix := "rulebase security rules " + name(c.RuleID) + " " + attr + " "
	return []string{"set " + prefix + list(c.Names)}, []string{"delete " + prefix + list(c.Names)}, nil
}

// renderRule writes every attribute of a rule, so that a rule removed by a
// cleanup can be restored as it was.
func renderRule(c design.AddRule) ([]string, error) {
	r := c.Rule
	if r.HasUnrenderedAttributes() {
		return nil, fmt.Errorf("paloalto: rule %s has unsupported attributes", r.ID)
	}
	if _, response := securityAction(r.DenyResponse); response != r.DenyResponse {
		return nil, fmt.Errorf("paloalto: rule %s has an unsupported deny response", r.ID)
	}
	if len(r.ServiceEntries) > 0 || r.Window != (firemon.TimeWindow{}) {
		return nil, fmt.Errorf("paloalto: rule %s: inline services and validity windows need objects (service, schedule)", r.ID)
	}
	src, err1 := operandTexts(r.Source)
	dst, err2 := operandTexts(r.Destination)
	if err := errors.Join(err1, err2); err != nil {
		return nil, fmt.Errorf("paloalto: rule %s: %w", r.ID, err)
	}
	p := "set rulebase security rules " + name(r.ID) + " "
	action := map[firemon.Action]string{firemon.ActionPermit: "allow", firemon.ActionDeny: "deny"}[r.Action]
	services := r.Services
	if r.DefaultPorts {
		services = append(slices.Clone(services), "application-default")
	}
	out := []string{
		p + "from " + list(orAny(r.From)),
		p + "to " + list(orAny(r.To)),
		p + "source " + list(orAny(src)),
		p + "destination " + list(orAny(dst)),
		p + "application " + list(orAny(r.Applications())),
		p + "service " + list(orAny(services)),
	}
	if action != "" {
		out = append(out, p+"action "+cmp.Or(r.DenyResponse, action))
	}
	for _, c := range r.Conditions {
		if c.Kind == firemon.ConditionApplication {
			continue
		}
		criterion, ok := renderCriterion(c)
		if !ok {
			return nil, fmt.Errorf("paloalto: rule %s has an unsupported criterion", r.ID)
		}
		out = append(out, p+criterion)
	}
	out = append(out, ruleOptions(p, r)...)
	if c.Before != "" {
		out = append(out, "move rulebase security rules "+name(r.ID)+" before "+name(c.Before))
	}
	return out, nil
}

// renderCriterion writes typed values only if reading them back preserves
// each restriction. A reserved value or lost quoting can widen a rule.
func renderCriterion(c firemon.Condition) (string, bool) {
	key, _, _ := strings.Cut(c.Raw, " ")
	if key != "source-user" && key != "category" {
		return "", false
	}
	if criterionKind(key) != c.Kind || len(c.Values) == 0 || c.Raw != key+" "+strings.Join(c.Values, ",") {
		return "", false
	}
	value := list(c.Values)
	words, ok := splitWords(value)
	p := path{words: words}
	if !ok || strings.ContainsAny(value, "\r\n\x00") || !slices.Equal(anyless(p.value()), c.Values) {
		return "", false
	}
	return key + " " + value, true
}

// profileTypes are the security profile types of a rule's profile setting.
var profileTypes = []string{"virus", "spyware", "vulnerability", "url-filtering", "file-blocking", "wildfire-analysis", "data-filtering"}

// inspectionLines writes a rule's inspection in PAN-OS terms; entries of
// another vendor's terms have no PAN-OS form and are left out (migration
// reports them).
func inspectionLines(p string, inspection []string) []string {
	var out []string
	for _, in := range inspection {
		kind, value, _ := strings.Cut(in, " ")
		switch {
		case kind == "group":
			out = append(out, p+"profile-setting group "+name(value))
		case slices.Contains(profileTypes, kind):
			out = append(out, p+"profile-setting profiles "+kind+" "+name(value))
		}
	}
	return out
}

// ruleOptions writes the attributes that do not match addresses.
func ruleOptions(p string, r firemon.SecurityRuleSpec) []string {
	var out []string
	switch r.Scope {
	case firemon.ZoneScopeIntra:
		out = append(out, p+"rule-type intrazone")
	case firemon.ZoneScopeInter:
		out = append(out, p+"rule-type interzone")
	case firemon.ZoneScopeAny:
	}
	if r.NegateSource {
		out = append(out, p+"negate-source yes")
	}
	if r.NegateDestination {
		out = append(out, p+"negate-destination yes")
	}
	out = append(out, describe(strings.TrimSuffix(p, " "), r.Description, r.Tags)...)
	if r.Schedule != "" {
		out = append(out, p+"schedule "+name(r.Schedule))
	}
	if r.Group != "" {
		out = append(out, p+"group-tag "+name(r.Group))
	}
	if r.Log.Start {
		out = append(out, p+"log-start yes")
	}
	// log-end defaults to yes on PAN-OS: always say which.
	if r.Log.End {
		out = append(out, p+"log-end yes")
	} else {
		out = append(out, p+"log-end no")
	}
	if r.Log.Forward != "" {
		out = append(out, p+"log-setting "+name(r.Log.Forward))
	}
	out = append(out, inspectionLines(p, r.Inspection)...)
	if r.Disabled {
		out = append(out, p+"disabled yes")
	}
	return out
}

func orAny(values []string) []string {
	if len(values) == 0 {
		return []string{"any"}
	}
	return values
}

// list writes one value or a bracketed list.
func list(values []string) string {
	if len(values) == 1 {
		return name(values[0])
	}
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = name(v)
	}
	return "[ " + strings.Join(quoted, " ") + " ]"
}

// bracket always writes a bracketed list, as group members require.
func bracket(values []string) string {
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = name(v)
	}
	return "[ " + strings.Join(quoted, " ") + " ]"
}

// name quotes a name that contains spaces.
func name(s string) string {
	if strings.ContainsAny(s, " \t\"") {
		return strconv.Quote(s)
	}
	return s
}

func portListText(ports traffic.PortSet) string {
	if ports.IsAll() {
		return "0-65535"
	}
	return ports.String()
}

// DeploymentProfile binds the isolated candidate batch to the renderer's
// transaction boundary. Set-format backups can lack the software version.
func DeploymentProfile() firemon.DeploymentProfile {
	return firemon.DeploymentProfile{
		Platform: firemon.VendorPaloAlto.PlatformKey(), CandidateBoundary: CommitCommand, OptionalVersion: true,
	}
}

// DeployCommands returns the rendered set commands followed by
// CommitCommand: the deployment session submits the set commands and
// commits them atomically as one candidate batch.
func DeployCommands(s design.Script) []string {
	if len(s.Commands) == 0 {
		return nil
	}
	return append(slices.Clone(s.Commands), CommitCommand)
}

// CommitCommand ends a deployment: the session sends the preceding commands
// as one native candidate batch.
const CommitCommand = "commit"

// maxNameLength is the PAN-OS limit for object and rule names.
const maxNameLength = 63

// Naming returns the design naming policy for PAN-OS: names may hold
// letters, digits, '.', '_', '-' and spaces, up to 63 characters, so IPv6
// colons and prefix slashes become '_'.
func Naming() design.Naming {
	return design.Naming{Sanitize: func(name string) string {
		b := []byte(name)
		for i, c := range b {
			ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' || c == ' '
			if !ok {
				b[i] = '_'
			}
		}
		if len(b) > maxNameLength {
			b = b[:maxNameLength]
		}
		return string(b)
	}}
}

// renderNAT writes a NAT rule and moves it before c.Before: the NAT
// rulebase is one first-match list.
func renderNAT(c design.AddNAT) ([]string, error) {
	r := c.Rule
	p := "set rulebase nat rules " + name(r.ID) + " "
	src, err1 := operandTexts(r.Source)
	dst, err2 := operandTexts(r.Destination)
	if err := errors.Join(err1, err2); err != nil {
		return nil, fmt.Errorf("paloalto: nat rule %s: %w", r.ID, err)
	}
	egress := cmp.Or(r.Egress, "any")
	out := []string{
		p + "from " + list(orAny(r.From)),
		p + "to " + list(orAny(r.To)),
		p + "source " + list(orAny(src)),
		p + "destination " + list(orAny(dst)),
		p + "service " + list(orAny(r.Services)),
		p + "to-interface " + name(egress),
	}
	switch t := r.TranslatedSource; t.Mode {
	case firemon.TranslationModeInterface:
		out = append(out, p+"source-translation dynamic-ip-and-port interface-address interface "+name(t.Interface))
	case firemon.TranslationModeAddress:
		addrs, err := operandTexts(t.Addresses)
		if err != nil {
			return nil, fmt.Errorf("paloalto: nat rule %s: %w", r.ID, err)
		}
		kind := "dynamic-ip"
		switch {
		case c.Bidirectional || t.StaticIP:
			kind = "static-ip"
		case t.PortTranslation:
			kind = "dynamic-ip-and-port"
		}
		out = append(out, p+"source-translation "+kind+" translated-address "+list(addrs))
		if c.Bidirectional {
			out = append(out, p+"source-translation static-ip bi-directional yes")
		}
	case firemon.TranslationModeUnset, firemon.TranslationModeNone:
	}
	if t := r.TranslatedDestination; t.Mode == firemon.TranslationModeAddress {
		addrs, err := operandTexts(t.Addresses)
		if err != nil || len(addrs) != 1 {
			return nil, fmt.Errorf("paloalto: nat rule %s: one translated destination", r.ID)
		}
		out = append(out, p+"destination-translation translated-address "+name(addrs[0]))
		if t.Port != 0 {
			out = append(out, p+"destination-translation translated-port "+strconv.Itoa(int(t.Port)))
		}
	}
	out = append(out, describe(strings.TrimSuffix(p, " "), r.Description, r.Tags)...)
	if r.Group != "" {
		out = append(out, p+"group-tag "+name(r.Group))
	}
	if r.Disabled {
		out = append(out, p+"disabled yes") // a rule carried over disabled must stay off
	}
	if c.Before != "" {
		out = append(out, "move rulebase nat rules "+name(r.ID)+" before "+name(c.Before))
	}
	return out, nil
}

// operandTexts writes address references: object names, or inline
// addresses and ranges.
func operandTexts(refs []firemon.AddressRef) ([]string, error) {
	out := make([]string, 0, len(refs))
	for _, r := range refs {
		if !r.IsInline() {
			out = append(out, r.Name)
			continue
		}
		switch e := r.Entry; e.Kind {
		case firemon.AddressKindPrefix:
			out = append(out, e.Prefix.String())
		case firemon.AddressKindRange:
			out = append(out, e.From.String()+"-"+e.To.String())
		case firemon.AddressKindFQDN, firemon.AddressKindUnset:
			return nil, fmt.Errorf("cannot write %s entry inline", e.Kind)
		}
	}
	return out, nil
}
