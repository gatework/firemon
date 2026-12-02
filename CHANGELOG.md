# Changelog

All notable changes are documented here, following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## v0.10.1 (2026-12-02)

- Validate explicit time zones against the saved snapshot. Date-only ticket deadlines resolve to 23:59 in the device time zone, including daylight saving transitions. An RFC 3339 timestamp retains its original instant.

- Search reports the same decision in the terminal, Markdown, JSON and batch tickets. Unresolved paths request confirmation (exit 4, `needs_review: true`). Brief reports name all premise kinds.
- Zone suggestions count distinct policies per zone and network, check overlapping outside prefixes and preserve explicitly declared HA roles.
- Health accepts one configuration or snapshot and identifies the physical members, assessed targets and rule count. Priority commands carry the assessment's source and settings.
- Migration opens with a short fidelity and readback summary. Use `-v` for item differences, `-vv` for the script and `--out` to save both complete files.
- `search`, `block` and safe `converge --plan` export one reviewed JSON artifact per device with `--plan-out`. `deploy --plan-file` previews it offline and `--apply` replays its original proof and command sequences against the target baseline.
- Device leases and persistent execution receipts cover writes, readback, PAN-OS commit or StoneOS save, and local snapshot refresh. Snapshot publication now binds raw and parsed content atomically. Model version 10 reparses older snapshots from their original text. Export a new review document after upgrading.
- Query and design preserve operator selectors. Application blocks keep their application restriction, and merged or time-limited plans recheck all recorded intents. Reports trace NAT handoffs by service and identify conflicts between inventory bindings and known routing outcomes.
- New port forwards are restricted to the requested clients. Scheduled access that requires permanent NAT, or a one-to-one mapping that exposes additional traffic, requires review.
- Migration verifies the exported target script, reports unrepresented constructs, and checks both directions of bidirectional NAT. HA hit evidence now tracks the expected members and their shared observation window.
- PAN-OS services preserve source and destination port lists across separate set statements. Domain queries apply address-group exclusions to DNS answers and retain possible first matches for partially overlapping wildcards. Explicit application defaults are verified during access and block planning, including ICMP.
- Deployment shares receipts across aliases of the same physical member and rechecks the member before commit or save. Migration verifies routing-policy bindings by ingress and keeps management interfaces out of forwarding. Cleanup checks inspection and logging across rule merges and verifies per-member hit evidence against the reviewed policy.
- Shared environment reads use stored configurations and hit counters until requested with `--live` or `collect`. File, environment and direct device reads use the configured PAN-OS time zone for schedules and policy fingerprints. An explicit `--timezone` takes precedence.
- When a runtime counter read fails, `hits --json` returns the device receipt and any readable rows with a nonzero exit status. An unconfirmed observation cannot replace known-good counters or be reimported for convergence.

## v0.10.0（2026-12-01）

- 环境缓存与配置读取共用厂商及设备选择器。hits 支持从共享缓存或联机读取计数，保留原始采集时间，支持 JSON 导出回读和同秒历史记录。

- parse、audit、usage 和 collect 支持共享环境中的 Hillstone 和 Palo Alto 配置。选中多台防火墙时会要求缩小范围。

## v0.8.0（2026-12-01）

- 使用 `snapshot import FILE --name NAME` 和 `snapshot list`。原 `collect --list` 在本次版本仍可使用。查询结论改读 `.result.status`。
- 普通 JSON 查询使用 `--json` 或 `--format json`，脚本从 `.result` 取数。设置路径由 `.path` 迁移至 `.result.path`。
- 与其他运维工具共享中文帮助、补全、凭据文件和终端契约。

## v0.7.0（2026-12-01）

- 新增共享设置命令和具名快照导入。运行参数接受进程环境和相邻 dotenv 覆盖，结构化输出与诊断按输出流区分。

## [0.6.1] - 2026-11-30

- Deploy confirmations support cancellation. In JSON mode the proposal stays on stdout and deployment diagnostics go to stderr.
- NetOps v0.7.0, Net Connector v0.13.0.

## [0.6.0] - 2026-11-30

- Select operator settings with `--settings FILE` and inspect the installed version with `--version`.
- Health report commands carry the selected settings, time zone and snapshot store.
- Update NetOps to v0.5.4 and Net Connector to v0.12.1.

## [0.5.0] - 2026-11-30

### Added

- `firemon deploy` leases the firewall by management address in the lease area every gatework tool shares (`~/.local/share/gatework/leases`, overridable with `$GATEWORK_LEASES_DIR`) before it opens a session, and releases the lease afterwards. A firewall that fabric or another tool is changing is refused with the holder's name; no command is sent. `--lease-ttl` bounds the lease (default 1h).
- `--authz <policy>` checks `$USER`'s `deploy` permission with netops `authz` before any session opens. Without the flag, behavior is unchanged. See `examples/authz.yml`.
- Updated NetOps to v0.5.3, Net Connector to v0.12.0 and Expect to v0.4.1.
- Added explicit `--backup-dir`, `--snapshot-name` and `--snapshot-store` arguments; the legacy spellings remain supported.

- Transparent firewalls (ADR 0020):
  - StoneOS management ports (`MGT0`) no longer make routes or claim addresses.
  - A routed firewall that also bridges, without zone bindings, is taken not to bridge the request, a stated premise (`--strict` keeps asking for zones).
  - `firemon zones suggest --inventory …` proposes the missing zone bindings from the rules, with evidence and confidence.
  - On 60 sampled corpus queries, indeterminate results went from 31 to 0.
- StoneOS `periodic day-in-month` and `day-range` schedules are parsed (they made rules using them undecidable) and render back in cleanup rollbacks.
- Cleanup verification checks one direction per outcome: both evaluations partition the same bound, so inclusion implies equality. This halves the CPU of that step (LAB9-IN `converge --plan` about 30% faster in the benchmark).
- `firemon usage --addr … --inventory …` searches the whole fleet. It lists precise references first (the object or rule side is the address, lies within it, or overlaps it) and folds broader networks into a count (`-v` lists them).



- Package `platform` exports the vendor bundle the CLI uses (`For`, `Vendors`, `Platform.MigrationTarget`), so backends parse, render, read hit counters and plan migrations without rebuilding it.
- `Platform.HARole` reads a member's runtime HA role: from the StoneOS prompt (`(M)`/`(B)`), and from the PAN-OS prompt or `show high-availability state` (`HAStateCommand`; not yet checked on a device).
- Design plans over the period the access must hold: a timed rule in force only part of it counts against the access (`query.ScheduleWorstCase`). A scheduled deny is a conflict for permanent access, and rules are extended only when they are in force exactly when the intent asks.
- Design: an undecidable deny that may match first (an application deny on a port no application claims) leaves the access indeterminate and names the rule, as ADR 0017 states; a plan that opens nothing is not verified.
- `migrate` translates policy-based routing between StoneOS and PAN-OS, keeping each entry's place in the order of every ingress it applies to; both renderers write policy routes and bindings.
- Fix: `nat` reports a rule in effect when any decided path uses it, and judges shadowing only on the paths its zones apply to.
- Fix: a deployment whose session close fails persists the settled (uncertain) record again.
- Fix: migration keeps a default static route distance the target's default.

- Fleet health and cleanup output (ADR 0019):
  - `firemon health --inventory DIR|FILE` scores every cluster with stated deductions and lists the first things to fix, each with the command that acts on it.
  - `converge` and `audit` print a summary by default (`-v` lists findings). `converge --inventory` accepts a backup directory; `--cluster` narrows the fleet; `--plan --out DIR` writes the cleanup and rollback files.
  - Coverage analysis includes rules restricted to applications, and finishes on every corpus firewall: a projection test, then an order-free fallback past the budget.
  - `parse`/`audit` count conditional rules apart from undecidable ones.
  - Performance: the wide query went from 1.7 s to 0.76 s (report spaces gathered once instead of merged piece by piece). Fleet review runs in parallel.

- `search` answers with scripts, firewall by firewall:
  - the existing rules that permit the traffic, in the device's own text (`Config.Source`, recorded by both parsers; `Config.RuleSource` puts the addresses, services and schedules a rule names before it);
  - the add or modify script, with its rollback, for what is still needed.

  `-v` keeps the reasoning and `-vv` the full detail. The model is version 6: snapshots are parsed again to record the source text.



- Hop chaining, change risk and operations output (ADR 0018):
  - **Bounded output.** Wide requests print a zone-pair summary and bounded lists (the /16-to-any probe went from 1.7 MB to 20 KB); `-v`/`--json` keep everything.
  - **One reading of each firewall.** Firewalls are described by flows; the conclusion says whether the plans add or modify rules, and rules not chosen for modification are named with the reasons. Applications are spelled as configured.
  - **NAT chaining.** A firewall whose NAT rewrites traffic hands the translated packet on: the next firewall is evaluated and planned for the server address and port it really sees.
  - **Change risk.** Planned changes are graded for risk, including bypassing a network-isolation deny.
  - **Operations.**
    - `--until` grants temporary access, through a validity window (StoneOS) or a one-time schedule (PAN-OS).
    - `--file` answers a CSV batch of tickets, each designed on the ones before it.
    - `--format markdown` prints a report ready for a ticket.

- Determinate verdicts with stated premises (ADR 0017):
  - A five-tuple query identifies the traffic as the standard application of its ports (tcp/22 is SSH). Rules for other applications no longer leave it "需确认".
  - Rules by user, URL category or domain name, and scheduled rules inactive at the query time, are taken not to match. The report lists each such premise with what it would change.
  - `--user` and `--url-category` settle those criteria exactly; `--strict` keeps the conservative reading.
  - The model is version 5 (predefined application groups). The PAN-OS application book gains the applications seen on production rulebases.
- `search` reports by flow:
  - Every source × destination item is followed through the firewalls it crosses, in order, with the deciding rule on each.
  - Firewalls are named `NAME(management address)`, taken from the backup file name or the inventory `host`, with their HA peers.
  - Planned rules print in full: action, zones, source, destination, service, application, time, logging and objects created. Modified rules show their state before the change.
- Fix: a plan with several parts on one cluster was never re-verified after merging, so it printed "方案验证未通过（未验证）" without commands. It is now replayed and verified from the current configuration.
- Input: full-width digits and punctuation are read as ASCII. A host written as a network or broadcast address (`10.1.1.0`) is flagged in case a mask is missing.

- `--inventory` accepts a configuration backup directory: its Hillstone and PAN-OS configurations become the fleet, read directly; the configured inventory file still supplies clusters, roles and zone bindings for the firewalls it names, the others pair into HA clusters by name and own what their routes reach.
- Paths follow the shared gatework layout: the settings file is `$FIREMON_CONFIG`, `./firemon.yml`, then `~/.gatework/firemon.yml` (was `~/.config/firemon/config.yaml`, which on macOS resolved under `~/Library/Application Support`), with relative paths resolved against it; credentials may come from the `.env` beside it under the process environment; snapshots default to `~/.local/share/gatework/firemon/snapshots` and deploy journals to `~/.local/share/gatework/firemon/deploy` (was the OS cache directory).

## [0.4.2] - 2026-11-21

- Use documentation IP ranges, example domains, and explicit dummy credential and certificate data in tests.

## [0.4.1] - 2026-11-21

- Update device sessions to net-connector v0.10.3 and the shared operations packages to netops v0.4.0.

## [0.4.0] - 2026-11-20

### Changed

- Use net-connector v0.10.1 and netops v0.2.0 for device sessions, deployment, parsing and port sets. The standalone set, parser and go-netops modules are no longer required.
- Device collection and deployment use in-process SSH with strict host-key checks. Use a management IP address and a trusted known-hosts file.
- PAN-OS deployments commit the candidate as one batch and require positive commit evidence. Set-format reads require an empty configuration diff before and after the read.

## [0.3.0] - 2026-11-20

### Changed

- **Breaking:** v2 rewrite. The module is rebuilt around `traffic` (exact set algebra), the `firemon` domain model and compiler, vendor packages for Hillstone and PAN-OS, and the `query`, `design` and `deploy` workflows. The v0.2 API is removed.

### Added

- `traffic`: exact IPv4/IPv6 address, port and service sets; spaces and disjoint regions.
- `firemon`: declarative configuration model, compiler, fingerprints, JSON round trip.
- `vendors/hillstone` and `vendors/paloalto`: parsers (including legacy StoneOS policy blocks) and renderers with rollback.
- `query`: ordered first-match evaluation with routing, NAT and undecidable-rule handling; address usage lookup.
- `design`: verified change plans that reuse objects, extend rules within the intent or add rules before the deciding deny.
- `deploy` and `adapter/netconnector`: fingerprint-checked, journaled deployment on go-netops `apply`.
- `audit`: redundant, shadowed, disabled, expired, undecidable and permit-any rules; unused objects.
- `adapter/filestore`: device snapshots used offline by every read command.
- `inventory`: locating the firewalls a flow crosses (ADR 0006) and planning on each.
- Predefined service books: embedded per-vendor defaults, device books with `--service-book`, `firemon services` (ADR 0007).
- Review round 2: route installation and ECMP, address-family split, single-list (PAN-OS) and separate (StoneOS) NAT first-match with zone checks per routed part, schedule modes, strict catch-all denies, unique rule names, readback equality on deploy, parsers that never widen unreadable rules.
- `intake` tolerant input, domain and application targets (ADR 0009), protected networks and HA clusters (ADR 0008), the `report` package with candidates and group aggregation (ADR 0010), `firemon check`.
- StoneOS service book: HTTP-EXT is tcp/80 and tcp/443 (confirmed on devices).
- Inventory: `role: active|backup` selects the member evaluated and planned on; `protected_zone` names the zone behind the protected networks, which act as routes to it, while the far end of a flow is reached through the peer zone (transparent firewalls); traffic with both ends behind one interface is reported as not crossing.
- Design treats rules ahead that only narrow by application, URL category or user as a warning, not a blocker; conflicts and warnings print even without changes.
- Policy convergence (ADR 0014): `firemon converge` reports unused objects (through a reference graph that includes QoS, DoS and PBF), rules that never take effect, broad permits and mergeable rules with their evidence and tier, and `--plan` designs the safe ones as changes verified to keep every decision, with rollback.
- Hit counters: `firemon hits` collects rule hit counters read-only (PAN-OS; StoneOS experimental) or imports them as JSON/CSV; converge uses them for zero-hit evidence.
- Migration (ADR 0015): `firemon migrate --to VENDOR` translates a configuration into the other vendor's commands with a fidelity report; untranslatable rules are carried over disabled.
- NAT design (ADR 0012): `--nat snat|dnat|static` with `--nat-ip`, `--nat-port`, `--egress` on `design` and `check --design`; reuses translations that already match first, reports conflicts and missing public addresses, places new NAT rules before the rule that would match first, and designs the matching security rule.
- First-match accuracy (ADR 0013): incomplete StoneOS rules never match, undecidable rules keep their certain part, PAN-OS interface addresses translate to the host.
- Policy-based routing (StoneOS pbr-policy and bindings) applied before the routing table, with conditional branches for user-group entries; NAT hits report their order position, translated traffic and skipped disabled rules (ADR 0011).
- `firemon` CLI: parse, query, usage, audit, design, deploy, collect, locate.
