package aliyuncloudfw

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/traffic"
)

// orderedRules validates cloud priority before evaluating first match. API
// pages may arrive in a different order. A tie has no provable winner.
func (s Snapshot) orderedRules() ([]Rule, error) {
	if err := s.Target.Validate(); err != nil {
		return nil, err
	}
	rules := slices.Clone(s.Rules)
	slices.SortFunc(rules, func(a, b Rule) int { return cmp.Compare(a.Order, b.Order) })
	ids := map[string]bool{}
	for i, r := range rules {
		if r.UUID == "" || ids[r.UUID] || r.Order < 1 || (i > 0 && rules[i-1].Order == r.Order) || (s.Complete && r.Order != i+1) {
			return nil, fmt.Errorf("cloudfw: missing or ambiguous ACL identity/priority at %q (%d)", r.UUID, r.Order)
		}
		ids[r.UUID] = true
	}
	return rules, nil
}

func (s Snapshot) bookIndex() (map[string]Book, error) {
	byName := make(map[string]Book, len(s.Books))
	ids := map[string]bool{}
	for _, b := range s.Books {
		if b.Name == "" || b.UUID == "" || ids[b.UUID] {
			return nil, fmt.Errorf("cloudfw: invalid book %q", b.Name)
		}
		if _, dup := byName[b.Name]; dup {
			return nil, fmt.Errorf("cloudfw: ambiguous book %q", b.Name)
		}
		ids[b.UUID] = true
		byName[b.Name] = b
	}
	return byName, nil
}

func cidr(text string) (firemon.AddressEntry, bool) {
	if p, err := netip.ParsePrefix(text); err == nil && p == p.Masked() && !p.Addr().Is4In6() {
		return firemon.PrefixEntry(p), true
	}
	if a, err := netip.ParseAddr(text); err == nil && !a.Is4In6() && a.Zone() == "" {
		return firemon.HostEntry(a), true
	}
	return firemon.AddressEntry{}, false
}

func ipBook(kind string) bool {
	return strings.EqualFold(kind, "ip") || strings.EqualFold(kind, "ipv6")
}

func addresses(kind, value string, books map[string]Book, version string) ([]firemon.AddressRef, bool) {
	switch strings.ToLower(kind) {
	case "net":
		e, ok := cidr(value)
		if ok && e.Prefix.Addr().Is6() == (version == "6") {
			return []firemon.AddressRef{firemon.InlineAddress(e)}, true
		}
	case "group":
		if b, ok := books[value]; ok && ipBook(b.Type) && !b.Dynamic && len(b.Members) > 0 {
			for _, member := range b.Members {
				if e, ok := cidr(member); !ok || e.Prefix.Addr().Is6() != (version == "6") {
					return nil, false
				}
			}
			return []firemon.AddressRef{firemon.NamedAddress(value)}, true
		}
	}
	return nil, false
}

func ports(r Rule, books map[string]Book) ([]firemon.ServiceEntry, bool) {
	proto := strings.ToUpper(r.Proto)
	if (proto == "ICMP" || proto == "ICMPV6") && r.DestPortGroup == "" && r.DestPort == "" && (r.DestPortType == "" || r.DestPortType == "port") {
		p, _ := traffic.ParseProtocol(proto)
		return []firemon.ServiceEntry{firemon.PortEntry(p, traffic.AnyPort())}, true
	}
	var values []string
	switch strings.ToLower(r.DestPortType) {
	case "port":
		if r.DestPortGroup != "" {
			return nil, false
		}
		values = []string{r.DestPort}
	case "group":
		b, ok := books[r.DestPortGroup]
		if !ok || b.Dynamic || !strings.EqualFold(b.Type, "port") || len(b.Members) == 0 || r.DestPort != "" {
			return nil, false
		}
		values = b.Members
	default:
		return nil, false
	}
	var entries []firemon.ServiceEntry
	for _, v := range values {
		p, err := traffic.ParsePortRange(strings.ReplaceAll(v, "/", "-"))
		if err != nil || v == "" || (p.Low == 0 && p.High == 0) {
			return nil, false
		}
		if proto == "ANY" {
			if !p.IsAny() {
				return nil, false
			}
			continue
		}
		if proto != "TCP" && proto != "UDP" {
			return nil, false
		}
		pr, _ := traffic.ParseProtocol(proto)
		entries = append(entries, firemon.PortEntry(pr, p))
	}
	if proto == "ANY" {
		return []firemon.ServiceEntry{{AnyProtocol: true}}, true
	}
	return entries, len(entries) > 0
}

func nativeRule(r Rule, books map[string]Book, version string) firemon.SecurityRuleSpec {
	spec := firemon.SecurityRuleSpec{ID: r.UUID, Description: r.Description}
	issues := slices.Clone(r.Unsupported)
	var ok bool
	if spec.Source, ok = addresses(r.SourceType, r.Source, books, version); !ok {
		issues = append(issues, "source "+r.SourceType+" "+r.Source)
	}
	if spec.Destination, ok = addresses(r.DestinationType, r.Destination, books, version); !ok {
		issues = append(issues, "destination "+r.DestinationType+" "+r.Destination)
	}
	if spec.ServiceEntries, ok = ports(r, books); !ok || (version == "6" && strings.EqualFold(r.Proto, "ICMP")) {
		spec.ServiceEntries = nil
		issues = append(issues, "service "+r.Proto+" "+r.DestPortType+" "+r.DestPort+" "+r.DestPortGroup)
	}
	switch strings.ToLower(r.Action) {
	case "accept":
		spec.Action = firemon.ActionPermit
	case "log":
		spec.Action = firemon.ActionPermit
		spec.Log.End = true
	case "drop":
		spec.Action = firemon.ActionDeny
	}
	switch strings.ToLower(r.Release) {
	case "false":
		spec.Disabled = true
	case "true":
	default:
		issues = append(issues, "release "+r.Release)
	}
	if len(r.Applications) != 1 || !strings.EqualFold(r.Applications[0], "ANY") {
		issues = append(issues, "application "+strings.Join(r.Applications, ","))
	}
	if (r.RepeatType != "" && !strings.EqualFold(r.RepeatType, "Permanent")) || r.StartTime != 0 || r.EndTime != 0 || r.RepeatStartTime != "" || r.RepeatEndTime != "" || len(r.RepeatDays) != 0 {
		issues = append(issues, "scheduled "+r.RepeatType)
	}
	for _, issue := range issues {
		spec.Conditions = append(spec.Conditions, firemon.Criterion(firemon.ConditionOther, issue))
	}
	return spec
}

// Config projects the observed ACL into the Firemon model. Use Query to
// establish protection for the requested addresses and the managed default.
func (s Snapshot) Config() (*firemon.Config, error) {
	rules, err := s.orderedRules()
	if err != nil {
		return nil, err
	}
	books, err := s.bookIndex()
	if err != nil {
		return nil, err
	}
	c := &firemon.Config{Vendor: firemon.VendorAliyunCloudFW, Hostname: s.Target.ID, VirtualSystem: s.Target.ResourceID}
	// Config has no representation for endpoint-specific traffic redirection
	// evidence. Its default is unknown; Query can prove default allow per intent.
	for _, b := range s.Books {
		if !ipBook(b.Type) {
			continue
		}
		g := firemon.AddressGroup{Name: b.Name, Description: b.Description}
		if b.Dynamic {
			g.Filter = "dynamic cloud asset membership"
		}
		for _, m := range b.Members {
			e, ok := cidr(m)
			if !ok {
				g.Invalid = append(g.Invalid, m)
			} else {
				g.Entries = append(g.Entries, e)
			}
		}
		c.AddressGroups = append(c.AddressGroups, g)
	}
	for _, r := range rules {
		c.Rules = append(c.Rules, nativeRule(r, books, s.Target.IPVersion))
	}
	return c, nil
}

func (s Snapshot) coverage(space traffic.Space) string {
	if !s.Complete {
		return "策略或依赖对象采集不完整"
	}
	if !s.Protected {
		return "缺少目标防火墙已开启且流量受保护的证据"
	}
	if s.Target.Boundary != "internet" {
		if !s.instanceProtected() {
			return "缺少此边界实例一致的防护开启回执"
		}
		return ""
	}
	needed := space.Src
	if s.Target.Direction == "in" {
		needed = space.Dst
	}
	if !s.ProtectedInternetAddresses().ContainsSet(needed) {
		return "请求的公网地址未被已开启防护的资产完整覆盖"
	}
	return ""
}

// Appliance ACLs use the firewall ID, whereas a CEN group can span
// firewalls and NAT observations identify a single proxy, not the gateway.
// A transit route record alone cannot stand in for its firewall.
func (s Snapshot) instanceProtected() bool {
	t := s.Target
	if len(s.Protection) == 0 {
		return false
	}
	for _, p := range s.Protection {
		if p.Region != t.Region || p.ResourceID == "" {
			return false
		}
		if t.Boundary == "nat" && (p.ParentID != t.ResourceID || p.ResourceID != s.Protection[0].ResourceID || p.Status != "normal") {
			return false
		}
	}
	return t.Boundary == "nat" || s.vpcProtected()
}

func (s Snapshot) vpcProtected() bool {
	group := strings.HasPrefix(s.Target.ResourceID, "cen-")
	firewalls := make(map[string]bool)
	diversions := make(map[string]bool)
	for _, p := range s.Protection {
		direct := !group && p.ParentID == "" && p.ResourceID == s.Target.ResourceID
		if direct || group && p.ParentID == s.Target.ResourceID {
			if p.Status != "opened" {
				return false
			}
			firewalls[p.ResourceID] = true
			continue
		}
		// A transit firewall can have both disabled and enabled routes.
		// Preserve the collector's requirement of at least one active route.
		diversions[p.ParentID] = diversions[p.ParentID] || p.Status == "opened"
	}
	for id, active := range diversions {
		if !active || !firewalls[id] {
			return false
		}
	}
	for id := range firewalls {
		if strings.HasPrefix(id, "vfw-tr-") && !diversions[id] {
			return false
		}
	}
	return len(firewalls) > 0
}

// ProtectedInternetAddresses returns the observed EIPs covered by this
// complete internet firewall table. DescribeAssetList reports individual
// public endpoints. A CIDR or an asset with no verified region cannot prove
// that a whole network is protected. Contradictory status excludes an EIP.
func (s Snapshot) ProtectedInternetAddresses() traffic.AddressSet {
	if !s.Complete || !s.Protected || s.Target.Boundary != "internet" || s.Target.Validate() != nil {
		return traffic.AddressSet{}
	}
	var open, other []netip.Prefix
	for _, p := range s.Protection {
		if p.Region != s.Target.Region {
			continue
		}
		entry, ok := cidr(p.Address)
		if !ok || !entry.Prefix.IsSingleIP() || entry.Prefix.Addr().Is6() != (s.Target.IPVersion == "6") {
			continue
		}
		prefix := entry.Prefix
		if p.Status == "open" {
			open = append(open, prefix)
		} else {
			other = append(other, prefix)
		}
	}
	return traffic.NewAddressSet(open...).Subtract(traffic.NewAddressSet(other...))
}

// Services uses the same grammar as policy requests. Bare ports default
// to TCP or inherit the preceding transport. Use ip/N for an IP protocol.
func (i Intent) Services() (traffic.ServiceSet, error) {
	for item := range strings.SplitSeq(i.Service, ",") {
		if strings.TrimSpace(item) == "" {
			return traffic.ServiceSet{}, fmt.Errorf("%w: empty cloud service item", traffic.ErrInvalidService)
		}
	}
	return intake.ParseService(i.Service)
}

func intentSpace(t Target, i Intent) (traffic.Space, error) {
	family := traffic.AnyIPv4()
	if t.IPVersion == "6" {
		family = traffic.AnyIPv6()
	}
	addr := func(text string) (traffic.AddressSet, error) {
		if strings.EqualFold(text, "any") {
			return family, nil
		}
		a, err := traffic.ParseAddressSet(text)
		if err != nil {
			return a, err
		}
		if a.IsEmpty() || !family.ContainsSet(a) {
			return a, fmt.Errorf("cloudfw: address outside IPv%s target", t.IPVersion)
		}
		return a, nil
	}
	src, err := addr(i.Source)
	if err != nil {
		return traffic.Space{}, err
	}
	dst, err := addr(i.Destination)
	if err != nil {
		return traffic.Space{}, err
	}
	svc, err := i.Services()
	if err != nil {
		return traffic.Space{}, err
	}
	return traffic.Space{Src: src, Dst: dst, Service: svc}, nil
}

// Query evaluates the first rule on each disjoint portion of the request.
// Incomplete observations and unresolved application/domain matches are
// explicitly reported. A port number cannot prove cloud application identity.
func Query(s Snapshot, i Intent) (Decision, error) {
	return QueryContext(context.Background(), s, i)
}

// QueryContext binds and evaluates a single observation with cancellation.
func QueryContext(ctx context.Context, s Snapshot, i Intent) (Decision, error) {
	if err := ctx.Err(); err != nil {
		return Decision{}, err
	}
	return NewEvaluator(s).Query(ctx, i, nil)
}

// Evaluator owns both the compiled policy and its observed protection scope.
// Callers cannot supply a model for a different observation of the same table.
type Evaluator struct {
	scope      Snapshot
	policy     *firemon.Firewall
	compileErr error
}

// NewEvaluator binds a single snapshot. A configuration error is reported
// only for traffic inside the observed protection scope.
func NewEvaluator(s Snapshot) *Evaluator {
	e := &Evaluator{scope: Snapshot{Target: s.Target, Complete: s.Complete, Protected: s.Protected, Protection: slices.Clone(s.Protection)}}
	if s.Complete && s.Protected {
		cfg, err := s.Config()
		if err == nil {
			e.policy, err = firemon.Compile(cfg)
		}
		e.compileErr = err
	}
	return e
}

// Query reports only the traffic actually decided by each rule, excluding
// earlier first matches. Cancellation never returns a settled decision.
func (e *Evaluator) Query(ctx context.Context, i Intent, observe func(string, traffic.Region)) (Decision, error) {
	if err := ctx.Err(); err != nil {
		return Decision{}, err
	}
	s := e.scope
	if err := s.Target.Validate(); err != nil {
		return Decision{}, err
	}
	space, err := intentSpace(s.Target, i)
	if err != nil {
		return Decision{}, err
	}
	d := Decision{Verdict: "indeterminate"}
	if d.Reason = s.coverage(space); d.Reason != "" {
		return d, nil
	}
	if e.compileErr != nil {
		return d, e.compileErr
	}
	fw := e.policy
	rem := traffic.NewRegion(space)
	var allow, deny bool
	for _, r := range fw.Rules() {
		if err := ctx.Err(); err != nil {
			return Decision{}, err
		}
		if r.Ignored() || !rem.Overlaps(r.Bound()) {
			continue
		}
		if !r.Decidable() {
			d.Possible = append(d.Possible, r.ID())
			reasons := r.Issues()
			d.Reason = fmt.Sprintf("策略 %s 含未能判定的条件：%s", r.ID(), reasons[0].Reason)
			return d, nil
		}
		match := r.Match()
		if observe != nil {
			observe(r.ID(), rem.Intersect(match))
		}
		d.Matches = append(d.Matches, r.ID())
		if r.Action() == firemon.ActionPermit {
			allow = true
		} else {
			deny = true
		}
		rem = rem.Subtract(match)
		if rem.Len() > 4096 {
			d.Reason = "请求拆分超出可验证上限"
			return d, nil
		}
		if rem.IsEmpty() {
			break
		}
	}
	if err := ctx.Err(); err != nil {
		return Decision{}, err
	}
	if !rem.IsEmpty() {
		d.Default = true
		allow = true
		d.Reason = "无显式规则匹配的流量按云防火墙缺省动作放通"
	}
	return cloudPolicyVerdict(d, s.Target, allow, deny), nil
}

func cloudPolicyVerdict(d Decision, target Target, allow, deny bool) Decision {
	if target.Boundary != "internet" {
		if d.Reason != "" {
			d.Reason += "。"
		}
		d.Reason += "判定针对所选边界的控制面策略，实际转发路径需由路由或流量日志证实"
	}
	switch {
	case allow && deny:
		d.Verdict = "partial"
	case deny:
		d.Verdict = "denied"
	default:
		d.Verdict = "allowed"
	}
	return d
}
