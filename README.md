# firemon

Firewall policy automation for Hillstone StoneOS and Palo Alto PAN-OS: parse a running configuration, answer "is this traffic allowed and by which rule", design the smallest verified change that permits a request, render it as device commands, and deploy it safely.

Module `github.com/gatework/firemon`, Go 1.26 or later.

For operators and product owners, the Chinese [capability inventory and roadmap](docs/product-roadmap.md) tracks policy search, NAT investigation, change design, and the evidence required to pilot each capability.

Alibaba Cloud Firewall internet, VPC and NAT ACL tables can be searched, reviewed as editable Firemon scripts, applied and verified through the official SDK. The operator guide includes a complete offline example and the distinction between ACLs and gateway NAT mappings. [Alibaba Cloud Firewall operations](docs/aliyun-cloudfw.md)

## Install

```sh
go install github.com/gatework/firemon/cmd/firemon@latest
```

## Command line

For a multi-device access request, `search --plan-out DIR` exports verified physical member changes. It adds a content-addressed `.order` file when the whole request is settled. Keep these files together. After the change, `firemon order verify FILE` rechecks the original flows from member receipts and observed configurations. When upgrading from v0.14.0 or v0.15.0, replace `verify --order FILE` with `order verify FILE`. Model 13 orders and member plans can be replayed directly. Regenerate and review model 12 orders and plans from verified configuration text. Historical receipts remain bound to the original approval. The JSON schema is `firemon.order.verify.v1` and retains the original audit fields. Use `--journal DIR` to read an existing execution journal. Exit 0 closes the ticket. Exit 4 identifies missing evidence, drift or unresolved access.

The everyday question is source, destination and service:

```sh
firemon collect                                  # refresh the firewall configurations
firemon search --src 192.0.2.5 --dst 198.51.100.25 --service 22
firemon search --no-design --src 192.0.2.5,192.0.2.8 --dst 198.51.100.25 --service 22
firemon search --src "192.0.2.0 255.255.255.0，198.51.100.5-9" --dst "203.0.113.80、api.example.com" --service "443, udp 53, app:ssh"
firemon nat --ip 10.0.5.20          # NAT both ways: how an internal address goes out and is published, or what a public one maps to
firemon block --dst 203.0.113.66 --service 445   # block on every firewall: already blocked, or a verified deny rule
firemon health --environment lab --offline              # fleet policy health: score per firewall and what to fix first
firemon health --environment lab --select id=fw1 --offline                    # the same assessment for one backup (or select a fixed snapshot ID)
firemon usage --addr 198.51.100.25 --environment lab --offline  # where an address is referenced across the fleet (decommission / re-IP)
firemon zones suggest --environment lab --offline       # zone bindings for transparent firewalls, from their rules, to confirm into the inventory
firemon converge plan --environment lab --offline --cluster LAB-EDGE --out ./cleanup   # verified cleanup script and rollback
```

The inventory locates each part of the request by protected networks, zone bindings and routing. The report identifies the HA member whose configuration was assessed, the first deciding rule for each part, NAT, and traffic that needs confirmation. An L3 binding that conflicts with a determinate route requires confirmation for the affected addresses.

For missing access, the planner prices each eligible existing rule by the actual new objects, group members and rule references. At equal cost it prefers matching endpoints, logging, then device order. It verifies the selected change against the exact traffic and requested schedule. A new rule logs at session start and end by default. Use `--no-log` to disable logging or `log_setting` to select a PAN-OS forwarding profile.

A five-tuple is identified as the standard application of its ports (tcp/22 is SSH), and rules for other applications do not match it. Rules by user, URL category or domain name, and scheduled rules inactive at the query time, are taken not to match. Each such assumption is listed under 前提 together with what it would change (ADR 0017). Use `--service app:SSH` when the application is different, `--user` and `--url-category` to settle those criteria, or `--strict` for the conservative reading. The default text and Markdown reports list each matched permit or deny rule in device order, with its original configuration and the client source, destination and service that matched it. Each device section then shows proposed edits or insertions, risks, and verified forward and rollback commands. Terminal command blocks have a four-space margin and preserve native indentation. Markdown and exported scripts retain the original command text. A request with both verified changes and unresolved flows lists the affected traffic separately.

Use `--no-design` to see the current policy outcome for each source, destination and service. A confirmed same-side path and an unknown path have distinct outcomes. `--at` uses this view for a specified time. `-v` adds referenced objects, parsed rule fields, zones and snapshot evidence. `-vv` adds individual hops, NAT and candidate rules. Use `--resolve` for DNS. Exit 0 means the request is settled. Exit 3 means a verified change or a definite missing permission in a query. Exit 4 means some part still needs review, and may include independently verified physical changes. Invalid input returns 2, and operational errors return 1.

Operations (ADR 0018):

```sh
firemon search --src 192.0.2.5 --dst 198.51.100.25 --service 22 --until 2026-12-31     # temporary access: validity window or one-time schedule
firemon search --file tickets.csv          # ticket,src,dst,service[,from zone,to zone,until,description]; each ticket designed on the ones before
firemon search --format markdown ...       # paste into the ticket; --format json (or --json) for tools
```

In a batch, a later ticket may use a verified rule or translation from an earlier ticket, including an earlier ticket with a pending scope. Its verdict names the prerequisites in `depends_on`. Each device gets one combined script replayed against its original baseline. In JSON the first contributing row carries the script and its `script_ticket_lines`, using the physical CSV line numbers. Each contributing row names the same device approval in `artifact` when exported.

Every planned change is graded for risk:
- any address, or a network wider than /16;
- any service, or more than 100 ports;
- a sensitive service (SMB, RDP, Telnet, ...) across zones;
- placement before a deny, rated high when that deny isolates a network.

At `-vv` the report also identifies alternative rules considered for extension and explains why the planner passed them over. Detailed reports summarize wide requests by zone pair and list each related policy definition once. A firewall whose NAT rewrites the traffic hands the translated packet to the next firewall. That firewall is evaluated, and planned, for the addresses and port it really sees.

`block` checks every firewall in the inventory for the specified traffic. It reports an existing deny or designs a deny ahead of the first possible match and verifies its exact scope. After a manual change, use `collect` for a fresh configuration. An imported snapshot retains its original evidence.

Export a single request or CSV batch with `search --plan-out DIR`. A partial physical result keeps `needs_review` and lists the unresolved original tuples in `pending_scopes`. A script can select the verified device file from `firewalls[].artifact` and inspect its `change_scopes`. The report is under `result` for a single request and `result[].report` for CSV. Use `change --show FILE` to review each device plan and `change --verify ATTEMPT` for a fresh read against one execution. Use `order verify FILE --environment lab` for the whole order, or add `--snapshot ID` to select a post-change configuration capture. This offline check requires every changed member’s persistence receipt and current policy evidence. It returns 4 while any member or dependent request needs review.

Set the tool defaults with `--settings FILE`. Firemon otherwise reads `$FIREMON_CONFIG`, `./firemon.yml`, or `~/.gatework/firemon.yml`. Paths in settings resolve relative to the settings file. Use `--environment lab` to choose an inventory and shared cache. The environment can also be selected by `GATEWORK_ENVIRONMENT` or the settings field `environment`. The optional Firemon topology supplies HA roles and security-zone ownership. Direct SSH credentials can be read from an explicit `--env-file` or the adjacent private dotenv file.

Run `firemon collect` to read the current running configurations, then use `firemon search --src 192.0.2.5 --dst 198.51.100.25 --service 22`. Port `22` means TCP/22. An ordinary search reads the most recent saved configuration for each device, including after its refresh interval expires. Use `--live` to reconnect during a query. Collection and search use the configured environment or `default.yml`, and can match Firemon's standalone topology to swtele's inventory. With none of these configured they use the sole named inventory environment. If several are available, set `environment` once in `firemon.yml`. When only a topology and a local NetOps configuration backup are available, search verifies the backup's SHA-256 receipts and identifies its batch in the output.

Import a backup directory with `firemon cache import DIR --environment lab`. Use its snapshot ID to repeat an analysis against the same configurations. Query JSON places the report in `result` and includes the device evidence in `freshness` where available. `firemon cache status` shows the environment's current coverage.

```yaml
# ~/.gatework/firemon.yml
environment: lab
topology: firemon/inventory.yaml   # ~/.gatework/firemon/inventory.yaml
timezone: Asia/Shanghai
```

```yaml
# ~/.gatework/firemon/inventory.yaml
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

The environment inventory supplies each physical member's stable ID, platform and management address. The optional topology file uses the same member IDs to assign HA clusters, roles and protected networks. `hits import` and `hits collect` record physical-member counters separately.

```sh
firemon search --src 192.0.2.5 --dst 198.51.100.25 --service 22
```

Both `zones` and `protected` entries accept `virtual_router`. For example, `{zone: trust, virtual_router: tenant-a, protected: true, networks: [192.0.2.0/24]}` binds that prefix to one routing table. An entry without `virtual_router` belongs to the device default. Use `search --virtual-router tenant-a` to select the source context when prefixes overlap. The older `protected:`/`protected_zone:` keys still read as protected zones. A transparent (layer-2) firewall needs the far side bound too. If the path is unresolved, `search` requests confirmation and exits 4. The JSON field `needs_review` gives that decision alongside the traffic `status`, including in each batch report. A confirmed same-zone or same-side path can settle without a policy change.

`zones suggest` counts distinct policies for each candidate network and zone. Overlap with outside address space lowers its confidence. A suggested inventory includes a member's HA role only when the inventory already declares it.

`health` reports physical members, evaluated targets and rules on the evaluated members. Its follow-up commands reuse the selected source, settings and service definitions. Use `--cluster` to select part of a fleet.

### Collect running configurations

```sh
firemon collect                         # all selected physical firewalls
firemon collect -p 2                    # at most two simultaneous SSH sessions
firemon collect --select 192.0.2.10     # one management address
```

Each run reads the current configurations over SSH with up to eight simultaneous logins by default. Progress shows completed, successful, failed and active devices. The final line gives the batch directory containing the collected configurations and their SHA-256 receipts. Use `-o DIR` to choose a snapshot root, or set `parallel` and `snapshots` in `firemon.yml` for later runs.

A failed read returns a nonzero exit status even when an older configuration is available. The next search can use each successful observation immediately.

With a Firemon topology and a standalone `swtele.yml`, Firemon uses the device inventory named by swtele's `inventory` setting. It collects only the physical members listed in the topology, including HA peers. It matches stable device IDs, hostnames or management addresses, including the `name-IP` form. Credentials come from the process environment or the private `~/.gatework/.env` file (mode `0600`). Set `NC_DEVICE_USERNAME` and `NC_DEVICE_PASSWORD`, or their platform-specific equivalents. The default SSH policy verifies the host key against `~/.ssh/known_hosts`.

To select a separate environment, use `--environment lab`, set `environment: lab` in `firemon.yml`, or export `GATEWORK_ENVIRONMENT=lab`. Firemon also recognizes `~/.gatework/environments/default.yml`. Collection includes all supported firewalls in that environment. Use `--topology FILE` to collect only registered members, or narrow the selection with `--select` and `--exclude`.

```yaml
# ~/.gatework/environments/lab.yml
inventory: lab-devices.yml
```

```yaml
# ~/.gatework/environments/lab-devices.yml
devices:
  - {id: edge-a, mgmt: 192.0.2.10, platform: palo_alto}
  - {id: edge-b, mgmt: 192.0.2.11, platform: hillstone}
```

### Query device configurations

To query an exported running configuration directly, pass `--device-config FILE` to `search`, `nat`, `usage`, `parse`, `audit`, `health`, `block`, `converge`, `migrate` or `predefined-service`. Any filename works. Use `firemon snapshot list` and `firemon snapshot show ID` to inspect imported evidence.

```sh
firemon snapshot list --environment lab

# Query the last collected configuration of one firewall and name the access request
firemon search --select id=pa1 --src 10.1.0.0/24 --dst 192.0.2.10 --service tcp/443 --name REQ-1001

# Objects, diagnostics and rules that cannot be evaluated offline
firemon parse --device-config fw1.txt

# Check the original client, public address and port against a native NAT table
firemon nat --device-config fw1.txt --ip 198.51.100.80 --src 203.0.113.9 --dst 198.51.100.80 --service tcp/80 --virtual-router trust-vr --verbose

# Inspect up to 64 endpoint pairs per ticket. The verdict and plan cover every pair.
firemon search --environment lab --snapshot ID --file tickets.csv --flow-page 2 --format markdown

# Which objects and rules reference an address
firemon usage --environment lab --select id=fw1 --offline --addr 198.51.100.11

# Redundant, shadowed, expired and disabled rules, permit-any rules, unused objects
firemon audit --environment lab --select id=fw1 --offline

# Transparent (layer-2) HA clusters: bind the protected zone and the far side (see firemon.yaml
# above); the selected member's configuration supplies the review and plan.
firemon search --topology firemon.yaml --src 192.0.2.5 --dst 198.51.100.25 --service tcp/9600

# Publish a server port (DNAT) with its security rule; NAT rules match in order, so the
# new rule goes before the rule that would otherwise match first (snat and static work alike)
firemon search --select id=fw1 --src any --dst 10.0.5.20 --service tcp/443 \
  --nat dnat --nat-ip 198.51.100.50 --nat-port 8443 --name REQ-1002

# Policy convergence: unused objects, ineffective, broad and mergeable rules. The plan subcommand generates
# safe cleanups as commands verified to keep every decision, with rollback
firemon hits collect --environment lab --select id=pa1   # optional: read-only hit counters
firemon hits import --file counters.csv --name pa1                    # archive an existing observation
firemon hits show --name pa1 -v                                      # inspect per-rule counters and timestamps
firemon converge --environment lab --select id=pa1 --snapshot ID -v                              # list findings and evidence
firemon converge plan --environment lab --select id=pa1 --snapshot ID                        # review verified cleanup and rollback

# Migration to another vendor: draft the mapping, fill in the ports, translate
firemon migrate --environment lab --select id=fw1 --offline --to paloalto --init-mapping map.yaml
firemon migrate --environment lab --select id=fw1 --offline --to paloalto --mapping map.yaml --out pa-migration

# Plan the change for the selected member
firemon change --plan --environment lab --select id=fw1 --src 10.1.0.5 --dst 192.0.2.10 --service tcp/8443
```

Built-in services differ by vendor, model and release. `firemon predefined-service --vendor hillstone` prints the default book. Pass a corrected JSON book such as `{"MODEL-PORTS": ["tcp/8080"]}` with `--predefined-service` when reading a device or collecting a snapshot. `firemon predefined-service --environment lab --select id=MEMBER --snapshot ID` prints the effective definitions for that member under the selected parser settings. If devices give a requested name different meanings, use an explicit service such as `tcp/8080`. A rule with a missing service name can still decide traffic covered by a known service in that rule. Other traffic remains a possible match (see ADR 0007).

Addresses accept `10.0.0.1`, `10.0.0.0/24`, `10.0.0.1-10.0.0.9` and `any`; services accept `tcp/443`, `udp/53`, `tcp/8000-8010`, `icmp`, `icmp/8`, `89` and `any`, comma separated. Transparent (layer-2) firewalls take zones from the inventory bindings, or from `--from-zone` and `--to-zone`, because routing cannot derive them.

`migrate` summarizes fidelity, disabled deny rules and target readback on the first screen. Exit 4 asks for review of a disabled deny or a readback issue. Use `-v` for each difference, `-vv` for the complete command sequence, or `--json` for the structured report. With any output mode, `--out DIR` saves both the full script and the detailed report.

## Reviewed deployments

`search --plan-out DIR`, `block --plan-out DIR` and `converge plan --plan-out DIR` export verified device changes. A physical search can export the verified part of a ticket that still needs review. Each JSON file identifies one physical member by its management address, platform and ID. A fixed snapshot and selected physical member supply an offline baseline. During a live search, `--ssh-user` selects the device login and `--user` selects the traffic identity. A CSV batch exports one combined artifact per device and retains the original ticket order.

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

`change --plan --plan-file FILE` reviews the exported change against the selected evidence and stores the plan. Inspect it with `change --show DIGEST`. During the change window use `change --apply DIGEST --confirm DIGEST` and retain the execution ID for `change --verify EXECUTION_ID`. Execution checks physical identity, required HA role, current configuration, and the exact reviewed commands. The receipt distinguishes dispatch, readback, persistence and uncertainty.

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
| `report` | Per-firewall classification, candidate rules and plans |
| `adapter/yamlfile`, `adapter/dns` | Operator inventory file; optional domain resolution |
| `planfile` | Portable reviewed changes, validated by `Seal`, `Decode` and `Document.Replay` |
| `deploy` | Fingerprint-checked, journaled deployment on netops `apply` (records in netops `store/journal`) |
| `vendors/hillstone`, `vendors/paloalto` | Parsing and rendering per vendor |
| `adapter/netconnector` | Device access through net-connector `connector` (SSH, Hillstone/PAN-OS drivers, PAN-OS guarded config read and commit) |
| `adapter/filestore` | Snapshot directory: raw text, parsed configuration, fingerprint |

See the package examples (`go doc github.com/gatework/firemon/query`) and the [ADRs](docs/adr) for the model and the semantics.

## Semantics in one paragraph

Rules are evaluated in device order and the first match decides, deny rules included; disabled rules and rules outside their schedule do not match. Anything that cannot be evaluated offline (domain names, application identification, dynamic groups, unknown objects) makes a rule undecidable: the query reports `indeterminate` instead of guessing. A design extends an existing rule only when the extension cannot permit anything outside the request, places a new rule before a specific deny that blocks the request (check warns to confirm it), and is verified by applying it to a copy of the configuration before it is shown.

## Development

```sh
make build                                  # build the local bin/firemon executable
make check                                  # the full gate (STANDARD.md MOD-5)
make fuzz                                   # fuzz the algebra and both parsers
FIREMON_CORPUS=/path/to/backups make corpus # parse and prove on private configurations, aggregate output only
```

Set `FIREMON_BIN` on `make build` to choose the build destination. With `FIREMON_CORPUS` set, `make corpus FIREMON_BIN=bin/firemon-candidate` tests that exact executable and checks its digest after replay. Omitting `FIREMON_BIN` builds a temporary CLI for the run.

Test layers: unit and golden tests use synthetic fixtures under `testdata/`; the corpus tests run only when `FIREMON_CORPUS` is set; nothing in the test suite connects to a device. `internal/oracle` decides single packets by reading the rules top down, independently of the query engine, and `make corpus` proves the core algorithms on every configuration with it: the engine's first-match decisions on the boundary packets of every rule, designs that permit exactly the request and read back as predicted, cleanups that keep every decision and roll back exactly, and migrations that decide like the source.

## 工具运行设置

设备选择、缓存与快照、输出格式和退出码遵循[网络运维 CLI 契约](https://github.com/gatework/netops/blob/v0.18.0/docs/cli-contract.md)。

`firemon settings show --json` 显示配置路径及来源。`firemon settings validate FILE` 校验设置文件的字段与类型。

用 `firemon settings import FILE --dry-run` 预览默认位置，去掉 `--dry-run` 即可导入。默认位置的符号链接引用源文件，配置中的相对路径和相邻凭据继续从源目录读取。重复导入同一文件可直接成功，替换其他已有设置需加 `--replace`。
