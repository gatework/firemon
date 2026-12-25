# 0021 — Immutable address and port sets

Proposed for a local migration trial. Revisits [ADR 0002](0002-set-libraries.md).

## Context

Firemon maintains its own range algebra alongside two libraries. The existing netops dependency provides
`github.com/gatework/netops/set` and its ipset subpackage with the same operations for both
integers and `netip.Addr`. A policy still needs to distinguish a valid empty
set from an invalid or unresolved object.

## Decision

Store `ipset.Set` in `traffic.AddressSet` and `set.Set[uint16]` in
`traffic.PortSet`. Both zero values are empty. Keep service composition,
object resolution, ordered deny rules and indeterminate decisions unchanged.
Map relations by name because the two packages assign different numbers.

Keep Firemon's syntax in `traffic`. Full and empty sets encode as `any` and
`none`. Only text decoding accepts `none`. Mapped hosts and mapped prefixes
of length 96 or greater use IPv4. Shorter prefixes stay IPv6. Validate written
range families and check the endpoints again after unmapping.

Reject scoped address input before unmapping or constructing a prefix can
discard its zone. This deliberately closes the earlier path that could silently
match a different interface. A scoped address never matches a set. The typed
`AddressRange` constructor returns the empty set for invalid endpoints.
Parsing reports `ErrInvalidAddress` and a failed decode leaves its target intact.

Calculations can reveal a mapped-looking IPv6 range. For example, subtracting
`::fffe:0:0/96` from `::fffe:0:0/95` leaves `::ffff:0:0/96`. On input that
literal means all IPv4 addresses. Keep the computed result as IPv6 and fail
`MarshalText` with `ErrInvalidAddress` if decoding would change families or
reject an endpoint. The containing `/95` itself remains encodable. Use
`String` for display and `MarshalText` for persistence.

## Consequences

`AddressSet.Ranges`, `traffic.FormatRange` and `design.Naming.Address` use
`ipset.Range` in place of `netipx.IPRange`. Compare port sets with `Equal`
because `PortSet` no longer supports Go's equality operator. Plan text and
default object naming retain their existing formats.

Use a local Go workspace until the new netops version is available.
Keep `netipx` as a differential test oracle. Pin the released module and run
the independent module checks before integrating the change.
