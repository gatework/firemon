package firemon

import "strings"

// CleanupIssue explains why the effective definition alone cannot prove that
// an object with no static references can be removed and restored.
func (r References) CleanupIssue(o ObjectRef) string { return r.protected[o] }

// protectObjects distinguishes potential uses from actual static references.
// In particular, a dynamic filter is not a list of known members. Even when
// its membership is unavailable, a cleanup must preserve possible members.
func (b *refBuilder) protectObjects() {
	protected := make(map[ObjectRef]string)
	b.r.protected = protected
	b.protectPartial()
	if d := b.cfg.Declarations; d != nil {
		for _, ref := range d.Unrestorable {
			protected[ref] = "native definition cannot be restored exactly"
		}
		for _, s := range d.Shared {
			// The effective declaration may shadow a different kind in
			// the same namespace. Deletion can expose the hidden definition.
			protected[b.resolve(s.ObjectRef)] = "shared or shadowing definition requires namespace review"
		}
	}
	var dynamic bool
	for _, g := range b.cfg.AddressGroups {
		if g.Filter != "" {
			ref := ObjectRef{ObjectKindAddressGroup, g.Name}
			protected[ref] = "dynamic group membership cannot be established offline"
			dynamic = dynamic || b.r.live[ref]
		}
	}
	if dynamic {
		// We have no evaluator for the native expression (including
		// negation). Do not infer exclusion from the absence of a tag.
		for _, o := range b.r.all {
			if namespace(o.Kind) == ObjectKindAddress && protected[o] == "" {
				protected[o] = "possible member of a referenced dynamic address group"
			}
		}
	}
	// A retained group requires its dependencies, including nested groups.
	stack := make([]ObjectRef, 0, len(protected))
	for o := range protected {
		stack = append(stack, o)
	}
	for len(stack) > 0 {
		o := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, member := range b.members[o] {
			if protected[member] == "" {
				protected[member] = "member of a group requiring review"
				stack = append(stack, member)
			}
		}
	}
}

// Protect references hidden in diagnostics and objects with incomplete
// definitions even when a caller constructs a cleanup directly.
func (b *refBuilder) protectPartial() {
	const partial = "definition not fully modelled: a rollback could not recreate it"
	protected := b.r.protected
	for _, a := range b.cfg.Addresses {
		if len(a.Invalid) > 0 {
			protected[ObjectRef{ObjectKindAddress, a.Name}] = partial
		}
	}
	for _, g := range b.cfg.AddressGroups {
		if len(g.Invalid) > 0 {
			protected[ObjectRef{ObjectKindAddressGroup, g.Name}] = partial
		}
	}
	for _, s := range b.cfg.Services {
		if len(s.Invalid) > 0 {
			protected[ObjectRef{ObjectKindService, s.Name}] = partial
		}
	}
	for _, s := range b.cfg.Schedules {
		if s.Unsupported != "" {
			protected[ObjectRef{ObjectKindSchedule, s.Name}] = partial
		} else if b.cfg.TimeZoneFallback {
			protected[ObjectRef{ObjectKindSchedule, s.Name}] = "the device time zone is not established"
		}
	}
	if len(b.cfg.Diagnostics) > 0 {
		unread := unreadNames(b.cfg)
		for _, o := range b.r.all {
			if unread[o.Name] && protected[o] == "" {
				protected[o] = "named in a configuration line that was not parsed: it may be in use"
			}
		}
	}
}

// unreadNames returns the words of the configuration lines the parser did
// not read, quotes and list brackets removed.
func unreadNames(cfg *Config) map[string]bool {
	out := map[string]bool{}
	for _, d := range cfg.Diagnostics {
		for _, w := range strings.FieldsFunc(d.Text, func(r rune) bool { return r == ' ' || r == '[' || r == ']' || r == '\t' }) {
			out[strings.Trim(w, `"'`)] = true
		}
		for _, q := range strings.Split(d.Text, `"`)[1:] {
			out[q] = true // quoted names with spaces
		}
	}
	return out
}

// DeclaredObjectCount counts non-predefined objects in the effective namespace.
func (r References) DeclaredObjectCount() int { return len(r.all) }
