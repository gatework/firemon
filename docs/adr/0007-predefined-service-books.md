# 0007 — Predefined service books

Status: accepted (2026-11-17)

## Context

Rules reference built-in services ("HTTPS", "SNMP", "service-http") that configurations never declare. Their ports differ by vendor, and Hillstone states that the predefined services vary with the device model and release. The Perl reference loaded them from per-vendor database tables that are not part of the repository.

## Decision

- `firemon.ServiceBook` maps predefined names to entries. Its JSON form uses service expressions such as `{"DNS": ["tcp/53", "udp/53"]}`. Repeated keys must describe the same traffic.
- Each vendor embeds a default book (`vendors/<vendor>/predefined_services.json`). The Hillstone default follows the supplied StoneOS `show service predefined` table (112 names, 111 complete). The truncated `Internet-Locator-Servi~` row (tcp/1002) is omitted pending its full object name. HTTP covers tcp/80 and tcp/8080, HTTP-EXT covers tcp/7001, and McIDAS covers both tcp/112 and udp/112. PAN-OS ships `service-http` (tcp/80, tcp/8080) and `service-https` (tcp/443).
- A device book passed with `--predefined-service` (parser `Options.Services`) replaces default entries of the same spelling. For policy rules, services declared in the configuration take precedence over both.
- A snapshot stores the effective predefined book alongside the parsed configuration in the same generation. Both named queries and model upgrades use it. Older snapshots recover their materialized predefined objects. Definitions hidden by local objects were absent from those older snapshots.
- Operator input accepts names case-insensitively. If matching spellings or device books assign different protocol/port sets to a requested name, the request requires an explicit protocol/port expression.

## Consequences

`firemon config --services --vendor hillstone` prints the effective book for review against the device. Pass corrected JSON with `--predefined-service` when reading the device or importing a backup. `firemon config --services --snapshot-name NAME` displays the recorded book. To change a saved definition, collect a new snapshot with the corrected book.
