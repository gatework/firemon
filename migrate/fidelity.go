package migrate

// Fidelity is how faithfully an item was translated.
type Fidelity uint8

// Fidelities, from best to worst.
const (
	FidelityUnset Fidelity = iota
	// FidelityExact: the target matches exactly what the source matched.
	FidelityExact
	// FidelityApproximate: the target differs in a stated, bounded way.
	FidelityApproximate
	// FidelityUntranslatable: the target cannot express the item; a rule
	// is carried over disabled.
	FidelityUntranslatable
)

// String returns the fidelity name.
func (f Fidelity) String() string {
	switch f {
	case FidelityUnset:
		return "unset"
	case FidelityExact:
		return "exact"
	case FidelityApproximate:
		return "approximate"
	case FidelityUntranslatable:
		return "untranslatable"
	default:
		return "invalid"
	}
}

// MarshalText implements encoding.TextMarshaler.
func (f Fidelity) MarshalText() ([]byte, error) { return []byte(f.String()), nil }
