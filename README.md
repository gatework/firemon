# firemon

Firewall policy automation for Hillstone StoneOS and Palo Alto PAN-OS: parse a running configuration, answer "is this traffic allowed and by which rule", design the smallest verified change that permits a request, render it as device commands, and deploy it safely.

Module `github.com/gatework/firemon`, Go 1.27 or later.

For operators and product owners, the Chinese [capability inventory and roadmap](docs/product-roadmap.md) tracks policy search, NAT investigation, change design, and the evidence required to pilot each capability.

Alibaba Cloud Firewall internet, VPC and NAT ACL tables can be searched, reviewed as editable Firemon scripts, applied and verified through the official SDK. The operator guide includes a complete offline example and the distinction between ACLs and gateway NAT mappings. [Alibaba Cloud Firewall operations](docs/aliyun-cloudfw.md)

## Install

```sh
go install github.com/gatework/firemon/cmd/firemon@latest
```

## Upgrading to policy model 21

Review the [project audit and upgrade checklist](docs/review-model-21.md) before changing writers. Rebuild physical plans and orders from verified configuration text and approve them again. Recollect NAT, CEN and transit firewall observations to capture their parent resources. The CLI JSON envelope and result versions stay unchanged.

## Upgrading from v0.27 through v0.30

CLI and linked operations use [`gatework.operation.v2`](docs/cli-json-v2.md). Decode `result` by `operation` and `result_version`. Search, change actions and order verification use result version 5. Rebuild approvals using the current policy model. See [observation and operation contracts](docs/adr/0024-observation-and-operation-contracts.md). Before switching writers, resolve outstanding executions with the previous version and retain all journals. See the [policy review](docs/policy-review.md) for reproducible cases.

### Earlier installations on v0.25

Keep the previous binary and its private data together. Resolve outstanding writes against their original receipts. This release uses [Gatework directory layout 3](docs/operations-lifecycle.md) and a new snapshot format. It does not migrate existing journals. Collect fresh evidence and review a new plan before resuming changes. A missing receipt in the new directory cannot establish whether a previous write succeeded.

- Keep the journal and all its receipts in `data/changes/firemon/` under the selected environment. Managed journal bindings are relative to the environment. Use the previous binary for read-only inspection of earlier releases.
- `netconnector.OpenConfigurations` returns `*collection.Configurations`. For HA roles use `OpenRoleConfigurations` and call `Inventory()`. Use `terminal.Recorder` for `SSHConfig.Recorder`. The explicit `--dump` output may include sensitive configuration text. Ordinary diagnostic summaries omit raw lines.

## Command line

When multiple firewalls explicitly protect the same subnet, search evaluates each participating firewall in policy order. The order includes each crossing and carries changes only for members that need them.

For a multi-device access request, `search --plan-out DIR` exports verified physical member changes. It adds a content-addressed `.order` file when the whole request is settled. Keep these files together. After the change, `firemon order --verify FILE` rechecks the original flows from member receipts and observed configurations. When upgrading from v0.14.0 or v0.15.0, replace `verify --order FILE` with `order --verify FILE`. Rebuild and review physical orders and member plans from earlier models using the archived configuration text. Historical receipts remain bound to the original approval. The JSON operation is `firemon.order.verify` with `result_version` 5. Use `--environment lab` to read the receipts recorded in that environment. Exit 0 confirms the control-plane evidence for the entire order. Exit 4 identifies missing evidence, drift or unresolved access.

For an access query, supply the source, destinations and service. Use `firemon search --help` for usage, examples, and all command and global options.

`firemon nat --ip ADDRESS` shows the first matching translation on each verified forwarding path. For outbound traffic it follows the protected source network and managed next hops. A lookup by backend or public IP also checks explicit publications and translated pools across the fleet. Use `-v` for the matching native rules and `--dst` to check one destination. A dynamic address pool identifies the eligible addresses for a session.

```sh
firemon collect                                  # refresh the firewall configurations
firemon search --src 192.0.2.5 --dst 198.51.100.25 --service 22
firemon search --no-design --src 192.0.2.5,192.0.2.8 --dst 198.51.100.25 --service 22
firemon search --offline --explain --strict --src 192.0.2.5 --dst 198.51.100.25 --service 22
firemon search --src "192.0.2.0 255.255.255.0，198.51.100.5-9" --dst "203.0.113.80、api.example.com" --service "443, udp 53, app:ssh"
firemon nat --ip 10.0.5.20          # NAT both ways: how an internal address goes out and is published, or what a public one maps to
firemon block --dst 203.0.113.66 --service 445   # block on every firewall: already blocked, or a verified deny rule
firemon audit --score --environment lab --offline              # fleet policy health: score per firewall and what to fix first
firemon audit --score --environment lab --select id=fw1 --offline                    # the same assessment for one backup (or select a fixed snapshot ID)
firemon config --ip 198.51.100.25 --environment lab --offline  # where an address is referenced across the fleet (decommission / re-IP)
firemon config --suggest-zones --environment lab --offline       # zone bindings for transparent firewalls, from their rules, to confirm into the inventory
firemon audit --plan --environment lab --offline --cluster LAB-EDGE --output ./cleanup   # verified cleanup script and rollback
```

The inventory locates each part of the request by protected networks, zone bindings and routing. The report identifies the HA member whose configuration was assessed, the first deciding rule for each part, NAT, and traffic that needs confirmation. An L3 binding that conflicts with a determinate route requires confirmation for the affected addresses.

For missing access, the planner prices each eligible existing rule by the actual new objects, group members and rule references. At equal cost it prefers matching endpoints, logging, then device order. It verifies the selected change against the exact traffic and requested schedule. Explicit business denies require `--override-deny` for a single request. The approval binds the affected deny IDs, traffic and any requested validity window. An unresolved condition on a potentially matching deny requires review. A new rule logs at session start and end by default. Use `--no-log` to disable logging or `log_setting` to select a PAN-OS forwarding profile.

A five-tuple is identified as the standard application of its ports (tcp/22 is SSH), and rules for other applications do not match it. Rules by user, URL category or domain name, and scheduled rules inactive at the query time, are taken not to match. Each such assumption is listed under 前提 together with what it would change (ADR 0017). Use `--service app:SSH` when the application is different, `--user` and `--url-category` to settle those criteria, or `--strict` for the conservative reading. The default text and Markdown reports list each matched permit or deny rule in device order, with its original configuration and the client source, destination and service that matched it. Each device section then shows proposed edits or insertions, risks, and verified forward and rollback commands. Terminal command blocks have a four-space margin and preserve native indentation. Markdown and exported scripts retain the original command text. A request with both verified changes and unresolved flows lists the affected traffic separately.

Use `--explain` for a single offline device query. It suppresses design and rejects live collection, DNS resolution, CSV and cloud targets. In MCP, set `explain: true` on `firemon_search`. Strict mode stays on by default in MCP. Use `--strict` for the equivalent CLI request.

Each `decision_details` row binds a member and path to its policy-side traffic, assumptions and first definite match. Preserve the native rule identifier and position together. A missing rule identifier can indicate a default action. Earlier undecidable rules appear under `possible`. Read `outcome` for the region and `verdict` for the ticket even if `first_match` supplies a definite fallback. A policy address may differ from the client address after NAT. The explanation covers at most 64 rows and 256 conditions for the whole request, independent of flow pagination. If `decision_details_truncated` is true, narrow the source, destination or service. Missing detail never establishes permission.

For repeated hit counters on one member, the greatest positive count establishes use. Equally large observations retain only matching timestamps. A reset conflict leaves the observation window unknown even when the snapshot provides a start time. Raw rows remain unchanged.

Both default search and `--no-design` show the current result by source, destination and service, with matched physical rules, object definitions and actual matching members. Use `--no-design` to omit planning and change scripts. A confirmed same-side path and an unknown path have distinct outcomes. `--at` uses this view for a specified time. `-v` expands full group membership, parsed rule fields and snapshot evidence. `-vv` adds individual hops, NAT and candidate rules. Use `--resolve` for DNS. Exit 0 means the request is settled. Exit 3 means a verified change or a definite missing permission in a query. Exit 4 means some part still needs review, and may include independently verified physical changes. Invalid input returns 2, and operational errors return 1.

| Requested access | Search flags |
| --- | --- |
| A transport service | `--service 443` |
| Two independent targets, TCP/443 and SSH on its default ports | `--service 443,app:ssh` |
| SSH running on TCP/443 | `--service 443 --application ssh` |
| A client connecting to a DNS name | `--dst api.example.org --service 443 --resolve` |

Quote service lists containing a comma in CSV. An explicit application in the ninth column constrains that row’s ports. Inline `app:` items and an explicit application cannot be combined. Each exported subset requires successful combined replay. For an open order inspect `segment` in `change --show FILE --json` and confirm its `scope_digest` separately with `--confirm-scope`. The order remains open. Each explicit NAT publication requires a single service target. Device FQDN cache observations belong to the individual `inventory.Member.DeviceDNS`. A client DNS answer supplies the destination for routing. PAN-OS may hold a different answer at the same time.

Use `collect --device-dns` or `search --live --device-dns` to request a read-only FQDN cache observation. Without an explicit probe, search uses saved device evidence. A missing remaining lifetime leaves the cache unavailable. To supply a complete observation offline, use `--device-dns-file FILE`. See the [migration guide](docs/cli-json-v2.md) and [approval rules](docs/adr/0023-verified-scopes.md).

### Offline shift review

Use `firemon patrol --environment lab --detail` or MCP `firemon_patrol` to inspect saved physical configuration evidence. The review reports broad permits, ineffective rules, unlogged permits and parsing issues separately. An optional environment file `config/firemon/patrol.yml` can hold up to 64 single IPv4 flows using one TCP or UDP destination port each.

```yaml
targets:
  - name: billing
    src: 192.0.2.10
    dst: 198.51.100.20
    service: tcp/443
    expected: allow
    severity: high
    # vr: trust-vr
    # from_zone: trust
    # to_zone: dmz
    # at: "2026-06-01T09:00:00Z"
```

Optional `vr`, `from_zone` and `to_zone` constrain the routing and policy context. Optional `at` fixes the RFC 3339 time used for both policy evaluations. These settings never change the observation clocks. The same addresses in different contexts remain separate watches.

Use `allow` or `deny`. Only a proven full permit or explicit deny across the evaluated path settles a flow. Missing permits, partial coverage and ambiguous ownership stay unknown. Both snapshots use the same review time for policy schedules. No DNS, cloud or device query runs. MCP reports ordinal labels instead of cluster and flow names. Without targets, the report still shows policy evidence and flags the missing list.

`firemon patrol --changes --json` uses matching regular collection receipts. To compare manually, pass `--before ID --after ID` with two physical snapshot IDs. The latest complete observations must be fresh, every member clock must advance, and the model, membership and HA primary must agree. A local import can illustrate a saved policy, with its missing device time called out. It cannot prove recovery. Without a verified pair, the latest local observation is displayed with changes pending review.

A change of affected rules can leave the total unchanged. Both `firemon patrol --changes` and `firemon review` align findings within a member and virtual system by rule identity and compare the compiled policy. Ambiguous identities and changed conditions require review. A configuration verdict alone cannot establish service recovery.

A fixed `firemon review` action carries `--basis` alongside the snapshot pair and `--subject-key`. Keep these arguments together to reuse the original evaluation instant for both snapshots. The result reports `evaluated_at` separately from the observation time. A successful check sets `decision_mode` to `matched_conditions`. A changed basis requires review. Omitting the basis evaluates both snapshots under current conditions (`current_conditions`), respecting an explicit watch `at` time. Authorization and evidence freshness always use the current request. Even a single scheduled receipt must match the physical snapshot, member count and observation window before a current finding is shown.

### Operations

```sh
firemon search --src 192.0.2.5 --dst 198.51.100.25 --service 22 --until 2026-12-31     # temporary access: validity window or one-time schedule
firemon search --file tickets.csv          # ticket,src,dst,service[,from zone,to zone,until,description,application]
firemon search --format markdown ...       # paste into the ticket; --format json (or --json) for tools
```

CSV headers are optional. When present, keep the [documented column order](docs/cli-json-v2.md) and leave any skipped fields empty. A CSV file can contain up to 1,024 data rows and 4 MiB of input, including comments. A file exceeding either limit is rejected before any ticket is processed. Use `tcp/443` or `tcp 443` for one port. A comma separates list entries, so `tcp,443` is ambiguous and rejected. Bare numbers are ports. For example, `17,443` means two TCP ports, `udp/53,54` means two UDP ports, and `proto/17` selects protocol 17.

With `--resolve`, a search shares up to 32 distinct names, four concurrent lookups and five seconds of DNS work across all rows. A missing or late answer leaves that destination pending. Wildcards stay symbolic. Without the flag, names can use the default route. A name that cannot be placed keeps the whole request open even when its literal IP targets are allowed.

In a batch, a later ticket may use a verified rule or translation from an earlier ticket, including an earlier ticket with a pending scope. Its verdict names the prerequisites in `depends_on`. Each device gets one combined script replayed against its original baseline. In JSON the first contributing row carries the script and its `script_ticket_lines`, using the physical CSV line numbers. Each contributing row names the same device approval in `artifact` when exported.

An unsupported address or service rejects the entire request or CSV row. Valid rows continue independently. In JSON, `resolutions` describes exact client traffic on the evaluated device and names the deciding or proposed rule. The strategy can be `satisfied`, `extend_rule`, `new_rule`, `review_required`, `no_firewall`, or `nat_change`. A read-only query can also return `change_required`. The field covers the full request on every flow page.

Every planned change is graded for risk:
- any address, or a network wider than /16;
- any service, or more than 100 ports;
- a sensitive service (SMB, RDP, Telnet, ...) across zones;
- placement before a deny, rated high when that deny isolates a network.

At `-vv` the report also identifies alternative rules considered for extension and explains why the planner passed them over. Detailed reports summarize wide requests by zone pair and list each related policy definition once. A firewall whose NAT rewrites the traffic hands the translated packet to the next firewall. That firewall is evaluated, and planned, for the addresses and port it really sees.

`block` checks every firewall in the inventory for the specified traffic. It reports an existing deny or designs a deny ahead of the first possible match and verifies its exact scope. After a manual change, use `collect` for a fresh configuration. An imported snapshot retains its original evidence.

Export a single request or CSV batch with `search --plan-out DIR`. A partial physical result keeps `needs_review` and lists the unresolved original tuples in `pending_scopes`. A script can select the verified device file from `firewalls[].artifact` and inspect its `change_scopes`. The report is under `result` for a single request and `result[].report` for CSV. Use `change --show FILE` to review each device plan and `change --verify ATTEMPT` for a fresh read against one execution. Use `order --verify FILE --environment lab` for the whole order, or add `--snapshot ID` to select a post-change configuration capture. This offline check requires every changed member’s persistence receipt and current policy evidence. It returns 4 while any member or dependent request needs review.

The CLI reads `gatework.yml` under `GATEWORK_HOME` (default `~/.gatework`). Start with a new root for layout version 4. If that location has older settings, use a separate empty absolute directory. Select an environment with `--environment lab` or `GATEWORK_ENVIRONMENT=lab`. Firemon reads `environments/lab/config/firemon.yml` and the inventory specified by its sibling `environment.yml`. Keep topology references inside that config directory. Firemon does not discover YAML from the working directory. Supply device credentials in `environments/lab/secrets/devices.env` or specify `--env-file` inside that secrets directory. Service deployments can pin external read-only credentials separately.

Run `firemon collect --all` to read the current running configurations, then use `firemon search --src 192.0.2.5 --dst 198.51.100.25 --service 22`. Port `22` means TCP/22. An ordinary search reads the most recent saved configuration for each device, including after its refresh interval expires. Use `--live` to reconnect during a query. Collection batches remain in `data/collections/firemon/batches/`. An explicit `collect --output DIR` exports an additional copy. Deleting the export leaves the managed receipts intact. The latest successful collection is published under `data/collections/firemon/latest`.

A Go backend can open the same fixed set, query the object catalog and NAT, evaluate access, and replay a sealed device plan. See the [executable Go example](configuration/example_test.go) and [CLI JSON migration](docs/cli-json-v2.md).

Import a backup directory with `firemon cache --import DIR --environment lab`. Use its snapshot ID to repeat an analysis against the same configurations. Query JSON places the report in `result` and includes the device evidence in `evidence` where available. `firemon cache --status` shows the environment's current coverage.

```yaml
# ~/.gatework/environments/lab/config/firemon.yml
timezone: Asia/Shanghai
firewalls:
  - name: LAB-EDGE-FW01
    cluster: LAB-EDGE
    role: active          # the member evaluated and planned on; the backup follows by HA
    zones:
      - {zone: l2-trust, protected: true, networks: [198.51.100.0/24, 203.0.113.0/24]}
      - {zone: l2-untrust, networks: [0.0.0.0/0]}   # not protected: where the far end is
  - name: LAB-EDGE-FW02
    cluster: LAB-EDGE
    role: backup
    zones:
      - {zone: l2-trust, protected: true, networks: [198.51.100.0/24, 203.0.113.0/24]}
      - {zone: l2-untrust, networks: [0.0.0.0/0]}
```

The environment inventory supplies each physical member's stable ID, platform and management address. Place `firewalls` directly in `firemon.yml` to select the managed physical members for both collection and search. Collection includes registered HA backups. Search uses the declared active member. A separate `topology: firemon/inventory.yaml` remains supported as an alternative to inline declarations. `hits --import FILE --name NAME` and `hits --collect` record physical-member counters separately.

```sh
firemon search --src 192.0.2.5 --dst 198.51.100.25 --service 22
```

Use `exclude` to remove subnets from a zone binding. For an internet edge, bind the protected server prefix to `trust` and use `{zone: untrust, networks: [0.0.0.0/0], exclude: [10.0.0.0/8]}`. Private peers in that excluded range bypass ownership-based edge selection in both directions, unless another binding in the same routing context covers them. On a protected entry, `exclude_peers` lists opposite-end networks whose traffic bypasses that firewall in either direction. For example, `{zone: INSIDE, protected: true, networks: [192.0.2.0/24], exclude_peers: [198.51.100.0/24]}` omits this ownership claim for traffic between the two prefixes. Other firewalls still evaluate their own protected networks. A domain needs a known destination address for an IP exclusion to apply.

Set `exclude_route_ownership: [192.0.2.0/24]` alongside `firewalls` when the inventory confirms that routing entries alone cannot establish ownership of those addresses. Explicit protected bindings, the opposite endpoint, and forwarding through a managed next hop still participate in the search.

A cluster with a protected network declaration takes its endpoint ownership from the inventory across all virtual routers and HA members. A cluster without declarations can derive ownership from its non-default routes. Both use routing tables for forwarding. Use `exclude_peers` on a protected binding to select which peers bypass the edge. At the topology level, `ignore_ownership_routes: [10.0.0.0/8]` removes that exact routing prefix from ownership inference across the inventory. More-specific routes and explicit protections remain eligible.

For a transparent circuit, set `peer_networks` on a protected zone when switch forwarding evidence identifies the prefixes across that circuit. Bind the same prefixes to the opposite zone. Both ends then constrain ownership, in either direction. Record the routing snapshot used, since dynamic routes can change.

For a routed edge with several internet exits, use `{virtual_router: default, networks: [0.0.0.0/0], exclude: [10.0.0.0/8]}` in `zones`. Omitting the zone applies the same peer exclusion while leaving the zone choice to the device routes and policy-based forwarding. A separate explicit zone binding can cover an exception. Ordinary unbound addresses still use routing. On a firewall protecting several zones, add `for_protected_zone: OFFICE` to the external exclusion to limit its effect on ownership to that zone. Other zones such as DMZ still use the actual forwarding path.

Both `zones` and `protected` entries accept `virtual_router`. For example, `{zone: trust, virtual_router: tenant-a, protected: true, networks: [192.0.2.0/24]}` binds that prefix to one routing table. An entry without `virtual_router` belongs to the device default. Use `search --virtual-router tenant-a` to select the source context when prefixes overlap. The older `protected:`/`protected_zone:` keys still read as protected zones. A transparent (layer-2) firewall needs the far side bound too. If the path is unresolved, `search` requests confirmation and exits 4. The JSON field `needs_review` gives that decision alongside the traffic `status`, including in each batch report. A confirmed same-zone or same-side path can settle without a policy change.

`zones suggest` counts distinct policies for each candidate network and zone. Overlap with outside address space lowers its confidence. A suggested inventory includes a member's HA role only when the inventory already declares it.

`health` reports physical members, evaluated targets and rules on the evaluated members. Its follow-up commands reuse the selected source, settings and service definitions. Use `--cluster` to select part of a fleet.

### Collect running configurations

```sh
firemon collect --all                   # all selected physical firewalls
firemon collect --all -p 2                    # at most two simultaneous SSH sessions
firemon collect --select 192.0.2.10     # one management address
```

Use `firemon collect --all --kind running-config --dry-run --json` to inspect targets and limits before opening any SSH sessions. The environment shares a cap of 50 by default. Set `collect.modules.firemon.parallel` in `environment.yml` to override the module default. Progress shows completed, successful, failed and active devices. The final line gives the batch directory containing the collected configurations and their SHA-256 receipts. Use `--output DIR` to export an additional copy.

A failed read returns a nonzero exit status even when an older configuration is available. The next search can use each successful observation immediately.

For an HA group, `search --live` selects the unique active member from roles observed on the configuration sessions. An incomplete roster or ambiguous roles require review. A collected snapshot preserves those observations for offline analysis. File imports use the declared roles. `snapshot --show` displays the roster and both role sources.

With a Firemon topology, collection includes the listed physical members and their HA peers. It matches stable device IDs, hostnames or management addresses, including the `name-IP` form. Credentials come from the process environment or the private environment file (mode `0600`). Set `NC_DEVICE_USERNAME` and `NC_DEVICE_PASSWORD`, or their platform-specific equivalents.

Without a topology, collection includes all supported firewalls in the selected environment. Use `--topology FILE` to collect only registered members, or narrow the selection with `--select` and `--exclude`.

```yaml
# ~/.gatework/environments/lab/config/environment.yml
inventory: lab-devices.yml
```

```yaml
# ~/.gatework/environments/lab/config/lab-devices.yml
devices:
  - {id: edge-a, mgmt: 192.0.2.10, platform: palo_alto}
  - {id: edge-b, mgmt: 192.0.2.11, platform: hillstone}
```

### Query device configurations

To query an exported running configuration directly, pass `--device-config FILE` to `search`, `nat`, `block`, `config`, `audit` or `migrate`. Any filename works. Use `firemon snapshot --list` and `firemon snapshot --show ID` to inspect imported evidence.

```sh
firemon snapshot --list --environment lab

# Query the last collected configuration of one firewall and name the access request
firemon search --select id=pa1 --src 10.1.0.0/24 --dst 192.0.2.10 --service tcp/443 --name REQ-1001

# Objects, diagnostics and rules that cannot be evaluated offline
firemon config --inspect --device-config fw1.txt

# Check the original client, public address and port against a native NAT table
firemon nat --device-config fw1.txt --ip 198.51.100.80 --src 203.0.113.9 --dst 198.51.100.80 --service tcp/80 --virtual-router trust-vr --verbose

# Inspect up to 64 endpoint pairs per ticket. The verdict and plan cover every pair.
firemon search --environment lab --snapshot ID --file tickets.csv --flow-page 2 --format markdown

# Which objects and rules reference an address
firemon config --ip 198.51.100.11 --environment lab --select id=fw1 --offline

# Redundant, shadowed, expired and disabled rules, permit-any rules, unused objects
firemon audit --environment lab --select id=fw1 --offline

# Transparent (layer-2) HA clusters: bind the protected zone and the far side (see firemon.yaml
# above); the selected member's configuration supplies the review and plan.
firemon search --topology firemon.yaml --src 192.0.2.5 --dst 198.51.100.25 --service tcp/9600

# Publish a server port (DNAT) with its security rule; NAT rules match in order, so the
# new rule goes before the rule that would otherwise match first (snat and static work alike)
firemon search --select id=fw1 --src any --dst 10.0.5.20 --service tcp/443 \
  --nat dnat --nat-ip 198.51.100.50 --nat-port 8443 --name REQ-1002

# Policy convergence: unused objects, ineffective, broad and mergeable rules. The --plan option generates
# safe cleanups as commands verified to keep every decision, with rollback
firemon hits --collect --environment lab --select id=pa1   # optional: read-only hit counters
firemon hits --import counters.csv --name pa1                    # archive an existing observation
firemon hits --show pa1 -v                                      # inspect per-rule counters and timestamps
firemon audit --candidates --environment lab --select id=pa1 --snapshot ID -v                              # list findings and evidence
firemon audit --plan --environment lab --select id=pa1 --snapshot ID                        # review verified cleanup and rollback

# Migration to another vendor: draft the mapping, fill in the ports, translate
firemon migrate --environment lab --select id=fw1 --offline --to paloalto --template map.yaml
firemon migrate --environment lab --select id=fw1 --offline --to paloalto --mapping map.yaml --output pa-migration

# Plan the change for the selected member
firemon change --plan --environment lab --select id=fw1 --src 10.1.0.5 --dst 192.0.2.10 --service tcp/8443
```

Built-in services differ by vendor, model and release. `firemon config --services --vendor hillstone` prints the default book. Pass a corrected JSON book such as `{"MODEL-PORTS": ["tcp/8080"]}` with `--predefined-service` when reading a device or collecting a snapshot. `firemon config --services --environment lab --select id=MEMBER --snapshot ID` prints the effective definitions for that member under the selected parser settings. If devices give a requested name different meanings, use an explicit service such as `tcp/8080`. A rule with a missing service name can still decide traffic covered by a known service in that rule. Other traffic remains a possible match (see ADR 0007).

Addresses accept `10.0.0.1`, `10.0.0.0/24`, `10.0.0.1-10.0.0.9` and `any`; services accept `tcp/443`, `udp/53`, `tcp/8000-8010`, `icmp`, `icmp/8`, `89` and `any`, comma separated. Transparent (layer-2) firewalls take zones from the inventory bindings, or from `--from-zone` and `--to-zone`, because routing cannot derive them.

`migrate` summarizes fidelity, effective policy differences and target readback on the first screen. Exit 4 requires human review of material differences such as HA, default actions, forwarding, security policy or NAT. Use `-v` for each difference, `-vv` for the complete command sequence, or `--json` for the structured report. With any output mode, `--output DIR` saves both the full script and the detailed report.

## Reviewed deployments

`search --plan-out DIR`, `block --plan-out DIR` and `audit --plan --plan-out DIR` export verified device changes. A physical search can export the verified part of a ticket that still needs review. Each JSON file identifies one physical member by its management address, platform and ID. A fixed snapshot and selected physical member supply an offline baseline. During a live search, `--ssh-user` selects the device login and `--user` selects the traffic identity. A CSV batch exports one combined artifact per device and retains the original ticket order.

From a configured lab environment, use an imported PAN-OS snapshot to generate and review a block for one device. Exit 3 means the block requires a verified change. The ticket names the exact artifact to preview.

```sh
(
  set -e
  review=$(mktemp -d)
  rc=0
  firemon block --environment lab --snapshot "$snapshot" --host 192.0.2.80 \
    --dst 198.51.100.91 --service tcp/54321 --plan-out "$review" --json >"$review/ticket.json" || rc=$?
  test "$rc" -eq 3
  plan=$(jq -er '.result | select(length == 1) | .[0].artifact' "$review/ticket.json")
  jq '{target, baseline, digest, script}' "$plan"
  firemon change --plan --environment lab --snapshot "$snapshot" --host 192.0.2.80 --plan-file "$plan"
)
```

`change --plan --plan-file FILE` reviews the exported change against the selected evidence and stores the plan. Inspect it with `change --show DIGEST`. Model 19 binds approval to the verified scope and checks each step of the translated policy path. Earlier approvals and receipts stay readable. Applying a change requires a fresh review under the current model.

During the change window, StoneOS operators can use `change --apply DIGEST --confirm DIGEST` and retain the execution ID for `change --verify EXECUTION_ID`. Execution checks physical identity, required HA role, current configuration and the exact reviewed commands. PAN-OS candidate execution requires device-native isolation and a clean candidate. The bundled connector supports a preflighted set/delete batch on single-system PAN-OS 11.1, 11.2 and 12.1 when both configuration and commit locks can be verified. A move command, an unrecognized device response or an unverified lock requires manual review. Collect the running configuration after a manual change. The receipt reports writes, readback, persistence, configuration publication and object index readiness.

CLI and SDK writers must share a private execution journal and physical device leases. An unresolved write blocks every new plan on that member, including another inventory alias. Verify with the original apply ID. A confirmed running configuration cannot establish a missing save acknowledgement. A verified return to baseline allows a new, explicitly confirmed apply.

NetOps v2 places private data under `v2`. Keep the old data root for historical lookup and re-import or collect the new baseline. Before upgrading, stop older writers and reconcile outstanding attempts with the version that created them. Checks cover registered journal roots. Reconcile attempts in unregistered directories before enabling writes. A legacy write without an attempt ID requires operator reconciliation. Keep the journal intact.

The seven operational workflows and their acceptance criteria are described in the [运维生命周期与验收](docs/operations-lifecycle.md).

## Library

| Package | Role |
|---|---|
| `traffic` | Exact set algebra: addresses (IPv4/IPv6), services, spaces and regions |
| `firemon` | Domain model (`Config`) and compiler (`Compile` → `Firewall`) |
| `query` | Ordered first-match evaluation with routing and NAT |
| `design` | Verified change plans: reuse objects, extend rules, add rules |
| `converge`, `hits` | Safe cleanup selection, policy equality and per-member observation windows |
| `migrate` | Target script, round-trip verification and fidelity report |
| `audit` | Shadowing, redundancy and hygiene review |
| `inventory` | Firewalls a flow crosses: protected networks, routing fallback, next-hop chains, HA clusters |
| `intake` | Tolerant reading of operator input with coded notes |
| `configuration` | Import, collect and reopen a fixed physical configuration set |
| `catalog` | Scoped objects, native declarations and reference edges |
| `access` | Evaluate current access and propose independently verified changes |
| `adapter/yamlfile`, `adapter/dns` | Operator inventory file; optional domain resolution |
| `planfile` | Portable reviewed changes, validated by `Seal`, `Decode` and `Document.Replay` |
| `deploy` | Fingerprint-checked, journaled deployment on netops `apply` (records in netops `store/journal`) |
| `vendors/hillstone`, `vendors/paloalto` | Parsing and rendering per vendor |
| `adapter/netconnector` | Device access through net-connector `connector` (SSH, Hillstone/PAN-OS drivers, PAN-OS guarded config read and commit) |
| `adapter/filestore` | Private snapshots, approved envelopes, source models, execution attempts and physical receipts |

Store the approved document and its source model with `journals.StorePlan`. Open the bound journal with `journals.OpenExecutions()` and close the handle after use. Use `deploy.New` for a proved plan or `deploy.NewDeferred` for lazy replay. For partial orders, pass the separately reviewed `ScopeDigest()` as `Request.ConfirmScope`. Verification takes the original apply ID and reads the receipt from the journal. See the [SDK migration notes](docs/cli-json-v2.md).

See the package examples (`go doc github.com/gatework/firemon/query`) and the [ADRs](docs/adr) for the model and the semantics.

## Semantics in one paragraph

The first active match in device order decides, including denies. An unresolved alternative can add matches while known members still decide their part. Explicit selectors apply in both modes. Where a premise is permitted, the report records it. Other possible matches with a conflicting action leave the verdict indeterminate. A plan must prove the requested access on a copy of the configuration and permit nothing outside the intent. Overriding a specific denial requires approval. The final catch-all exception must cover every affected address family.

## Development

```sh
make build                                  # build the local bin/firemon executable
make check                                  # the full gate (STANDARD.md MOD-5)
make fuzz                                   # fuzz the algebra and both parsers
FIREMON_CORPUS=/path/to/backups make corpus # offline checks, aggregate output only
FIREMON_CORPUS_LIST=/path/to/batches.json make corpus-json >report.json
```

Set `FIREMON_BIN` on `make build` to choose the build destination. With `FIREMON_CORPUS` set, `make corpus FIREMON_BIN=bin/firemon-candidate` tests that exact executable and checks its digest after replay. Omitting `FIREMON_BIN` builds a temporary CLI for the run.

Keep backups outside the repository. Use either one directory or a JSON array of absolute backup directory paths, in chronological order. The [offline validation guide](docs/corpus.md) explains sampling, per-stage coverage, failure and review counts, JSON output and interpretation limits.

The packet oracle reads compiled rules in order independently of the query engine. The parser and compiled model are shared. Synthetic cases supply independent expected tuples and actions. Replay checks the approved forward and rollback scripts on supported configurations. A passing check can include a rejected change or a migration requiring human review. Only site evidence can establish actual forwarding and device commit behavior.

## 工具运行设置

设备选择、缓存与快照、输出格式和退出码遵循[网络运维 CLI 契约](https://github.com/gatework/netops/blob/v2.4.0/docs/cli-contract.md)。

`firemon settings --show --json` 显示配置路径及来源。`firemon settings --validate --settings FILE` 校验设置文件的字段与类型。

用 `firemon settings --import FILE --dry-run` 预览默认位置，去掉 `--dry-run` 即可导入。默认位置的符号链接引用源文件，配置中的相对路径和相邻凭据继续从源目录读取。重复导入同一文件可直接成功，替换其他已有设置需加 `--replace`。
