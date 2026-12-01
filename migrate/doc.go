// Package migrate translates a firewall configuration of one vendor into
// the configuration of another: network, objects, schedules, rules in
// order and NAT, with a report that gives every item its fidelity.
//
// Translate returns the target model, its offline command script and a
// per-item report. The target parser reads the same script returned to the
// caller. Security rules, address and service sets, and policy-route matches
// and forwarding decisions are checked against the source. Rules retain their
// schedules' precision and time-zone qualifications. Management interfaces
// and routes that use them require separate out-of-band configuration.
// A missing readback or a semantic difference is reported.
// External constructs have a report entry even when they name no object.
// Unsupported security rules and constrained NAT mappings remain disabled
// on targets that can render a disabled representation.
package migrate
