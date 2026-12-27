package intake

import (
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/firemon/traffic"
)

// serviceSide accumulates the service field.
type serviceSide struct {
	set   traffic.ServiceSet
	apps  []string
	notes []Note
	// last is the protocol of the latest explicit item; bare ports after it
	// inherit it ("udp/53,54" means UDP 54).
	last traffic.Protocol
	opts Options
}

// ParseService reads a port or protocol filter using the same syntax as a policy request.
func ParseService(text string) (traffic.ServiceSet, error) {
	side := parseServices(halfWidth(text), Options{})
	if len(side.apps) != 0 || slices.ContainsFunc(side.notes, func(n Note) bool { return n.Code == CodeInvalid || n.Code == CodeUnknownApplication }) {
		return traffic.ServiceSet{}, ErrInvalidItem
	}
	if side.set.IsEmpty() {
		return traffic.ServiceSet{}, ErrNoService
	}
	return side.set, nil
}

// parseServices reads the service field.
func parseServices(text string, opts Options) serviceSide {
	if opts.Services != nil {
		opts.ServiceBooks = append(slices.Clip(opts.ServiceBooks), opts.Services)
	}
	side := serviceSide{opts: opts}
	// Only a keyword and a port in the same list item form "tcp 80".
	// Do not turn "tcp,80" into an accidental request for every TCP port.
	var keyword string
	var protocol traffic.Protocol
	for item := range strings.FieldsFuncSeq(text, listSeparator) {
		first := true
		for tok := range strings.FieldsSeq(item) {
			join := !first
			first = false
			if keyword != "" {
				prev := keyword
				keyword = ""
				dst, _, _ := strings.Cut(tok, "<-")
				if isPortSpec(dst) {
					if join {
						side.explicit(prev+" "+tok, protocol, tok)
					} else {
						side.notes = append(side.notes, Note{Field: FieldService, Code: CodeInvalid, Input: prev + "," + tok})
					}
					continue
				}
				side.item(prev)
			}
			if p, err := traffic.ParseProtocol(tok); err == nil && p.HasPorts() && strings.EqualFold(tok, p.String()) {
				keyword, protocol = tok, p
				continue
			}
			side.item(tok)
		}
	}
	if keyword != "" {
		side.item(keyword)
	}
	return side
}

func (s *serviceSide) item(tok string) {
	low := strings.ToLower(tok)
	switch {
	case low == "any" || low == "all":
		s.last = 0
		s.merge(tok, traffic.AnyService(), CodeUnset)
	case strings.HasPrefix(low, "app:"):
		s.application(tok, tok[4:])
	case isPortSpec(tok):
		s.barePort(tok)
	default:
		if s.protocolForm(tok) || s.named(tok) {
			return
		}
		if low == "ping" {
			s.merge(tok, traffic.PortService(traffic.ProtocolICMP, traffic.ICMPRange(8, 0, 0xff)), CodeServiceName)
			return
		}
		if s.opts.IsApplication != nil && s.opts.IsApplication(low) {
			s.application(tok, low)
			return
		}
		s.notes = append(s.notes, Note{Field: FieldService, Code: CodeInvalid, Input: tok})
	}
}

// protocolForm reads "tcp/80", "tcp:80", "80/tcp", "udp/53-60", "icmp",
// "icmp/8" and "proto/89" (protocol numbers).
func (s *serviceSide) protocolForm(tok string) bool {
	norm := strings.ToLower(strings.ReplaceAll(tok, ":", "/"))
	head, rest, separated := strings.Cut(norm, "/")
	if separated && rest == "" {
		s.notes = append(s.notes, Note{Field: FieldService, Code: CodeInvalid, Input: tok})
		return true
	}
	if isPortSpec(head) && rest != "" { // "80/tcp"
		head, rest = rest, head
	}
	if head == "proto" || head == "protocol" {
		head = "ip"
	}
	if p, err := traffic.ParseProtocol(head); err == nil && p.HasPorts() && rest != "" {
		s.explicit(tok, p, rest)
		return true
	}
	set, err := traffic.ParseServiceSet(head + suffix(rest))
	if err != nil {
		return false
	}
	s.last = 0
	if p, err := traffic.ParseProtocol(head); err == nil && p.HasPorts() {
		s.last = p
	}
	s.merge(tok, set, CodeUnset)
	return true
}

func suffix(rest string) string {
	if rest == "" {
		return ""
	}
	return "/" + rest
}

// explicit adds a destination port or range, optionally restricted by
// the source port as in the canonical expression "tcp/443<-1024-4095".
func (s *serviceSide) explicit(input string, p traffic.Protocol, ports string) {
	dstText, srcText, hasSrc := strings.Cut(ports, "<-")
	dst, err := parsePorts(dstText)
	src := traffic.AnyPort()
	if hasSrc && err == nil {
		src, err = traffic.ParsePortRange(srcText)
	}
	if err != nil {
		s.notes = append(s.notes, Note{Field: FieldService, Code: CodeInvalid, Input: input})
		return
	}
	s.last = p
	s.merge(input, traffic.NewService(p, src, dst), CodeUnset)
}

// barePort takes a port or port range without protocol: TCP, or the
// protocol of the item before it.
func (s *serviceSide) barePort(tok string) {
	r, err := parsePorts(tok)
	if err != nil {
		s.notes = append(s.notes, Note{Field: FieldService, Code: CodeInvalid, Input: tok})
		return
	}
	p, code := traffic.ProtocolTCP, CodeDefaultTCP
	if s.last.HasPorts() {
		p, code = s.last, CodeInheritedProtocol
	}
	s.merge(tok, traffic.PortService(p, r), code)
}

// named resolves a case-insensitive request only when all matching
// spellings and device books agree. It consumes an ambiguous token so it
// cannot fall through to an application of the same name.
func (s *serviceSide) named(tok string) bool {
	var set traffic.ServiceSet
	found := false
	for _, book := range s.opts.ServiceBooks {
		for name := range book {
			if !strings.EqualFold(name, tok) {
				continue
			}
			next, _ := book.Lookup(name)
			if found && !set.Equal(next) {
				s.notes = append(s.notes, Note{Field: FieldService, Code: CodeAmbiguousService, Input: tok})
				return true
			}
			set, found = next, true
		}
	}
	if found {
		s.merge(tok, set, CodeServiceName)
	}
	return found
}

func (s *serviceSide) application(input, name string) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		s.notes = append(s.notes, Note{Field: FieldService, Code: CodeInvalid, Input: input})
		return
	}
	if s.opts.IsApplication != nil && !s.opts.IsApplication(name) {
		s.notes = append(s.notes, Note{Field: FieldService, Code: CodeUnknownApplication, Input: input})
		return
	}
	s.apps = append(s.apps, name)
	s.notes = append(s.notes, Note{Field: FieldService, Code: CodeApplication, Input: input, Result: name})
}

func (s *serviceSide) merge(input string, set traffic.ServiceSet, code Code) {
	if !s.set.IsEmpty() && s.set.ContainsSet(set) {
		s.notes = append(s.notes, Note{Field: FieldService, Code: CodeDuplicate, Input: input, Result: set.String()})
		return
	}
	s.set = s.set.Union(set)
	if code != CodeUnset {
		s.notes = append(s.notes, Note{Field: FieldService, Code: code, Input: input, Result: set.String()})
	}
}

// errPortZero rejects port 0: no connection is made to it, so a request
// for it is a typing error.
var errPortZero = errors.New("intake: port 0")

// parsePorts reads a destination port or range; port 0 alone is refused
// (0-65535 still means every port).
func parsePorts(text string) (traffic.PortRange, error) {
	r, err := traffic.ParsePortRange(text)
	if err == nil && r.High == 0 {
		return r, errPortZero
	}
	return r, err
}

// isPortSpec reports "80" or "80-90".
func isPortSpec(s string) bool {
	lo, hi, isRange := strings.Cut(s, "-")
	if _, err := strconv.ParseUint(lo, 10, 16); err != nil {
		return false
	}
	if isRange {
		_, err := strconv.ParseUint(hi, 10, 16)
		return err == nil
	}
	return true
}
