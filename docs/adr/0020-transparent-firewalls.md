# 0020 — Transparent firewalls: management plane, bridge premise and zone suggestions

Status: accepted (2026-11-24). Builds on 0008 (protected networks), 0013 (layer-2 zones) and 0017 (premises).

## Context

On the configuration backups with the operator's inventory, 31 of 60 sampled queries ended "需确认". Every one of them was marked zones-needed, on four firewalls whose zones the inventory does not bind. In 20 of them, the firewalls that did decide the request had decided it fully. Two causes were found:
- **The management port was read as data plane.** The StoneOS transparent firewalls route only through `MGT0`, their out-of-band management port; two of them have it in zone `trust`. Its connected network made them owners of that /16, so they were located on requests they never inspect.
- **Routed traffic was flagged as possibly bridged.** A routed (layer-3) firewall with one virtual wire flagged every request as needing zones, including traffic routing had placed.

## Decision

- **Management plane.** `Interface.Management` marks out-of-band management ports; the StoneOS parser sets it for `MGT<n>`. Their addresses make no connected routes and no ownership claims.
- **Bridge premise.** The engine keeps `ZonesNeeded` (routing cannot tell whether an address sits on a bridged segment, as test V7 pins) and adds `Unplaced`: no route, or a path whose zone is unknown.
  - The trace lists a cluster under `ZonesNeeded` only when routing placed none of the traffic, or the request is strict.
  - Otherwise the cluster goes to `BridgeAssumed`, reported as the premise "按三层路由判定，假设不经过其透明网段".
- **`firemon zones suggest`** proposes inventory bindings for clusters that bridge and declare nothing.
  - Evidence comes from the rules: sources of rules from a layer-2 zone and destinations of rules to it, summarized to /16. A network needs at least two references and 10% of the busiest one. Zones named untrust/outside/wan face 0.0.0.0/0.
  - Confidence is high when no protected network is also seen outside, low when one is (virtual wires), none without evidence.
  - The output is YAML for the operator to confirm. It is never applied by itself.

## Consequences

The 60 sampled queries now all end determinate: 35 allowed, 18 blocked, 7 cross no firewall. `--strict` gives the earlier 27 indeterminate.

Comparison with operator bindings recovered one complete binding and one partial binding. A network referenced only by rules with zone Any needed explicit operator input.

Two transparent firewalls, whose rules name no layer-2 zone, get no evidence. Their bindings are listed as to fill in.
