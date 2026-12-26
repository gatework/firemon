package intake

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// Errors reported when a field yields nothing usable.
var (
	ErrNoSource      = errors.New("intake: no usable source address")
	ErrNoDestination = errors.New("intake: no usable destination address or domain")
	ErrNoService     = errors.New("intake: no usable service or application")
	// ErrFamilyMismatch reports a source and destination of different IP
	// families: no packet goes from one to the other.
	ErrFamilyMismatch = errors.New("intake: source and destination are of different IP families")
	// ErrInvalidItem reports an item that could not be read: a request is
	// answered as written or not at all, never for part of it.
	ErrInvalidItem = errors.New("intake: an item cannot be read")
	// ErrAmbiguousService reports conflicting definitions for one requested name.
	ErrAmbiguousService = errors.New("intake: service name has conflicting definitions")
)

// InputError retains the invalid items alongside the parse errors.
type InputError struct {
	Notes []Note
	cause error
}

func (e *InputError) Error() string { return e.cause.Error() }
func (e *InputError) Unwrap() error { return e.cause }

// Options tells Parse how to read names. The zero value reads only
// addresses, ports and protocols.
type Options struct {
	// Application narrows the port expression. It cannot be combined with inline app: targets.
	Application string
	// Services resolves service names such as "https" or "ssh".
	Services firemon.ServiceBook
	// ServiceBooks holds additional devices' predefined services. A named
	// request must have one meaning wherever the name is defined.
	ServiceBooks []firemon.ServiceBook
	// IsApplication reports whether a name is an application; such names
	// are matched against application-based rules.
	IsApplication func(name string) bool
}

// Request is the parsed operator input.
type Request struct {
	// Targets is the normalized union. Service and Applications summarize the input fields.
	Targets    []firemon.ServiceTarget
	Src        traffic.AddressSet
	Dst        traffic.AddressSet
	DstDomains []string
	Service    traffic.ServiceSet
	// Applications holds application names; with no port service given,
	// Service is any and the applications decide.
	Applications []string
	// SrcItems and DstItems are the addresses of each accepted item, in
	// input order: the flows a report lists are their pairs.
	SrcItems, DstItems []traffic.AddressSet
	Notes              []Note
}

// BaseScope holds the shared endpoints of the request. Select one target
// with WithTarget or pass the targets to access.Analyzer together.
func (r Request) BaseScope() firemon.Scope {
	return firemon.Scope{Src: r.Src, Dst: r.Dst, DstDomains: r.DstDomains}
}

// SingleScope rejects a union that cannot be represented by one intent.
func (r Request) SingleScope() (firemon.Scope, error) {
	if len(r.Targets) != 1 {
		return firemon.Scope{}, fmt.Errorf("%w: expected one service target, got %d", ErrInvalidItem, len(r.Targets))
	}
	return r.BaseScope().WithTarget(r.Targets[0]), nil
}

func normalizeTargets(r *Request, constrained bool) {
	if !r.Service.IsEmpty() && !constrained {
		r.Targets = append(r.Targets, firemon.ServiceTarget{Service: r.Service})
	}
	if len(r.Applications) == 0 {
		return
	}
	ports := traffic.AnyService()
	if constrained {
		ports = r.Service
	} else if r.Service.IsEmpty() {
		r.Service = ports
	}
	for _, app := range r.Applications {
		r.Targets = append(r.Targets, firemon.ServiceTarget{Service: ports, Application: app})
	}
}

// Parse reads the source, destination and service fields. An invalid,
// unsupported or ambiguous item fails the request. The returned notes identify how each
// item was handled even when a field yields nothing usable.
func Parse(src, dst, service string, opts Options) (Request, error) {
	var folded []Note
	fold := func(text string, field Field) string {
		if h := halfWidth(text); h != text {
			folded = append(folded, Note{Field: field, Code: CodeFullWidth, Input: text, Result: h})
			return h
		}
		return text
	}
	src, dst, service = fold(src, FieldSource), fold(dst, FieldDestination), fold(service, FieldService)
	s := parseAddresses(src, FieldSource)
	d := parseAddresses(dst, FieldDestination)
	v := parseServices(service, opts)
	if opts.Application != "" {
		name := strings.TrimSpace(opts.Application)
		if len(v.apps) != 0 || v.set.IsEmpty() || strings.ContainsFunc(name, listSeparator) || strings.Contains(name, ":") {
			v.notes = append(v.notes, Note{Field: FieldService, Code: CodeInvalid, Input: opts.Application})
		} else {
			v.application(opts.Application, name)
		}
	}
	req := Request{
		Src: s.set, Dst: d.set, DstDomains: slices.Compact(slices.Sorted(slices.Values(d.domains))),
		Service: v.set, Applications: slices.Compact(slices.Sorted(slices.Values(v.apps))),
		SrcItems: s.items, DstItems: d.items,
		Notes: slices.Concat(folded, s.notes, d.notes, v.notes),
	}
	normalizeTargets(&req, opts.Application != "")
	var errs []error
	var rejected []Note
	for _, n := range req.Notes {
		switch n.Code {
		case CodeAmbiguousService:
			errs = append(errs, fmt.Errorf("%w: %s %q: %w", ErrInvalidItem, n.Field, n.Input, ErrAmbiguousService))
			rejected = append(rejected, n)
		case CodeInvalid, CodeUnsupported, CodeUnknownApplication:
			errs = append(errs, fmt.Errorf("%w: %s %q (%s)", ErrInvalidItem, n.Field, n.Input, n.Code))
			rejected = append(rejected, n)
		case CodeUnset, CodeMasked, CodeMask, CodeShortRange, CodeWildcard, CodeDomain, CodeDefaultTCP, CodeInheritedProtocol,
			CodeServiceName, CodeApplication, CodeDuplicate, CodeFullWidth, CodeNetworkHost:
		}
	}
	if req.Src.IsEmpty() {
		errs = append(errs, ErrNoSource)
	}
	if req.Dst.IsEmpty() && len(req.DstDomains) == 0 {
		errs = append(errs, ErrNoDestination)
	}
	if req.Service.IsEmpty() {
		errs = append(errs, ErrNoService)
	}
	if !req.Src.IsEmpty() && !req.Dst.IsEmpty() && len(req.DstDomains) == 0 && !req.Src.SharesFamily(req.Dst) {
		errs = append(errs, ErrFamilyMismatch)
	}
	err := errors.Join(errs...)
	if len(rejected) > 0 {
		err = &InputError{Notes: rejected, cause: err}
	}
	return req, err
}
