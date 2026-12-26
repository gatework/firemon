# Glossary

跨模块术语与命令约定见 [NetOps 开发契约](https://github.com/gatework/netops/blob/HEAD/GLOSSARY.md)。


| Term | 中文 | Meaning in firemon |
|---|---|---|
| Device DNS observation | 设备 DNS 证据 | A complete, time-bounded FQDN answer on one physical member and policy view. |
| Scope digest | 分段范围摘要 | Separate confirmation bound to a member approval with verified and outstanding ticket ranges. |
| Write journal | 写入日志 | An environment's single active history for new physical and cloud changes. |
| Address object | 地址对象 | Named set of hosts, subnets, ranges or domain names (`firemon.Address`). |
| Address group | 地址组 | Named collection of address objects and groups (`firemon.AddressGroup`). Hillstone expresses it as an address with `member` lines. |
| Service object | 服务 | Named set of protocol and port tuples (`firemon.Service`). |
| Service group | 服务组 | Named collection of services (`firemon.ServiceGroup`). |
| Schedule | 时间表 | Absolute windows and weekly or monthly recurrences restricting a rule. |
| Security zone | 安全区域 | Group of interfaces that security rules are written between. |
| Virtual router | 虚拟路由器 | Routing context (Hillstone vrouter, PAN-OS virtual-router). |
| Static route | 静态路由 | Route declared in a virtual router; connected routes come from interface addresses. |
| Security rule | 安全策略 | One ordered entry of the rulebase (`firemon.SecurityRule`). |
| Static NAT | 静态 NAT | Fixed address correspondence. A bidirectional static mapping also supports connections initiated from the mapped side. |
| Dynamic NAT | 动态 NAT | Allocates an address from a pool or uses an egress interface address. A session observation identifies the actual allocation. |
| PAT | 端口地址转换 | The device may allocate a transport source port for each session. |
| Twice NAT | 源目同时转换 | One native rule rewrites both endpoints of a flow. |
| Source NAT | 源 NAT | Rewrites the original source. The rule can select a fixed address, a pool or an egress interface. PAT also rewrites source ports. |
| Destination NAT | 目的 NAT | Rewrites the original destination address and optionally its port. One native rule can rewrite both endpoints. |
| Space | 流量空间 | Product of source addresses, destination addresses and services (`traffic.Space`). |
| Region | 流量区域 | Union of disjoint spaces (`traffic.Region`). |
| Hit | 命中 | Part of a request a rule decides. |
| Shadowing | 遮蔽 | An earlier rule decides traffic a later rule also matches. |
| Undecidable rule | 不可判定规则 | A rule whose match is only partially known. Possible matches stay in device order until the outcome can be determined or is reported indeterminate. |
| Certain match | 确定命中范围 | Traffic known to match a rule even if additional unresolved operands might also match (`SecurityRule.Certain`). |
| Match bound | 可能命中范围 | A superset of the packets a rule can match (`SecurityRule.Bound`). |
| Deny response | 拒绝响应 | Device behavior for a denied packet or session, such as dropping it or issuing a reset. |
| Intent | 访问意图 | Requested access: sources, destinations, services. |
| Plan | 变更计划 | Vendor-neutral list of changes that realizes an intent. |
| Baseline fingerprint | 基线指纹 | Digest of the configuration a plan was designed against. |
| Redundant rule | 冗余策略 | Rule fully covered by earlier rules with the same action; safe to remove. |
| Shadowed rule | 被遮蔽策略 | Rule fully covered by earlier rules, at least one with the opposite action. |
| Reviewed artifact | 设备变更制品 | A netops change envelope binding the original requests or safe cleanup findings to a physical target, baseline, expected configuration and both command sequences. |
| Execution receipt | 下发回执 | Durable command, readback, persistence and snapshot results for one physical execution. |
| Attempt | 执行记录 | One invocation of apply or verify (`deploy.Attempt`). A repeat gets a new ID and carries the original write ID in `Receipt.Origin`. |
| Reconciliation | 复核 | A separately journaled read tied to the original attempt, physical member and approval. |
| Snapshot | 配置快照 | Immutable set of member observations, raw configurations, model versions and the interpretation context used for assessment. |
| Inventory | 防火墙清单 | Set of firewalls a flow is located across. |
| Owner | 归属防火墙 | Firewall protecting an endpoint by zone declaration or route evidence. An internal firewall and an Internet edge can both protect the same prefix. |
| Crossing | 经过防火墙 | Part of a flow one firewall routes between two of its interfaces. |
| Predefined service book | 预定义服务表 | Built-in service names and ports of a vendor or device (`firemon.ServiceBook`). |
| Protected network | 受保护网段 | Network a firewall protects behind a zone, declared in the inventory. |
| Cluster | 集群 | HA members evaluated and planned once. |
| Roster | 成员清单 | Physical devices and their declared HA membership, available before configurations are loaded (`inventory.Roster`). |
| Declared role | 登记角色 | Active, backup or unspecified in the management topology (`inventory.MemberRole`). Runtime HA observations use `firemon.HARole`. |
| Excluded traffic | 剔除地址 | Traffic whose ends no firewall owns. |
| Full match / partial match / need new | 完全命中 / 部分命中 / 需要新增 | Report classification of access control on one firewall. |
| Candidate rule | 候选修改策略 | Existing permit rule that could carry the remaining traffic. |
| Domain target / application target | 域名目标 / 应用目标 | Request part matched by domain pattern or application name. |
| Policy route | 策略路由 | Ordered PBR entry that chooses the egress before the routing table (`firemon.PolicyRoute`). |
| NAT intent | NAT 需求 | The translation asked with an access intent: source, destination (published port) or static (`design.NATIntent`). |
| Incomplete rule | 不完整策略 | A rule missing its action, an address or its service; the device ignores it (`SecurityRuleSpec.Incomplete`). |
| Live object | 有效引用对象 | An object reachable from a rule, NAT rule, policy route, interface, route or external construct through group membership (`firemon.References`). |
| Finding tier | 收敛层级 | Safe (a change keeping the effective policy exists and is verified) or Review (advice) (`converge.Tier`). |
| Evidence | 证据 | What a convergence finding rests on: the configuration, hit counters, or both (`converge.Evidence`). |
| Fidelity | 翻译保真度 | Exact, approximate (stated difference) or untranslatable (carried over disabled) (`migrate.Fidelity`). |
| Premise | 前提 | Assumption a determinate result rests on, stated in the report: the inferred application, or a user, URL-category, domain or schedule criterion taken not to hold (ADR 0017). |
| Inferred application | 推断应用 | Application family a firewall identifies on the standard ports of the requested service (`firemon.AppGuess`). |
| Flow | 流 | One source item to one destination item of a request, followed through every firewall it crosses (`access.Flow`). |
| Hop | 跳 | One firewall on a flow's way and the rules deciding the flow there (`access.Hop`). |
| Strict reading | 保守判定 | The evaluator uses explicit selectors and keeps unsupplied criteria possible without inferring the application from ports (`--strict`). |
| Hand-off | NAT 接力 | Traffic one firewall's NAT translates, evaluated as translated on the next firewall its routes reach (`inventory.Upstream`). |
| Change risk | 变更风险 | Grade of what a planned change opens or bypasses (`design.Risk`): any address, wide network, any service, sensitive service across zones, bypassed isolation deny. |
| Temporary access | 限时开通 | Access that ends at `--until`: a rule validity window or a one-time schedule. |
| Batch ticket | 批量工单 | One row of `--file`, designed on the changes of the rows before it. |
| Device view | 设备视图 | What one firewall does to a request: the existing rules permitting and denying its flows, the rules to add or modify, their risks (`access.DeviceView`). |
| Health score | 健康分 | 100 less stated deductions: rules that never take effect, broad and unlogged permits, unused objects, unreadable configuration (`health.Assess`). |
| Ineffective rule | 不生效策略 | A rule that never decides traffic: redundant, shadowed, disabled, expired, incomplete or never matching. |
| Conditional rule | 按条件匹配的策略 | A rule unresolved only by application, user, URL category or domain criteria, which a query settles under premises (`SecurityRule.Conditional`). |
| Assessment | 访问判定 | Current first-match verdict for the request, the evaluated members, original traffic scopes and outstanding evidence (`access.Assessment`). |
| Cluster assessment | 集群判定 | One logical firewall's contribution to the assessment, including the physical member evaluated (`access.ClusterAssessment`, JSON `firewalls[]`). |
| Proposal | 访问方案 | Current assessment and verified plans for the members participating in a requested change (`access.Proposal`). |
| Rule ID | 原生策略标识 | Device key or name in a native rule table. |
| Rule number | 策略顺序 | One-based ordinal in that rule table. |
| Rule decision | 策略判定 | Outcome for a traffic scope, with the native rule ID and position when an explicit rule decides it (`access.RuleDecision`). |
| Object ID | 对象标识 | Physical device, view, virtual system, namespace, object kind and native name. Routes and NAT entries also carry table or path identifiers where needed. |

Use `--topology FILE` or inline `firewalls` in the settings file to declare membership. Use `firemon cache --import DIR` to archive backups and `--snapshot ID` to reopen the recorded baseline.

## Go 接口、JSON 与调用方

| 领域 | Go 类型或方法 | 配套接口与调用方 |
| --- | --- | --- |
| 配置证据、成员、对象 | `configuration.SnapshotSet`、`catalog.Index` | 页面可按 `evaluated_member` 和完整对象 ID 关联设备、VSYS、原文及引用，CLI 使用 `config --objects` |
| 访问判定、变更提案 | `access.Analyzer.Evaluate`、`Plan` | `search` 和 operator 的 `search.plan` 返回 `verdict`、`disposition`、`rule_id`、`rule_number` |
| 地址转换 | `inventory.Inventory.LookupNAT`、`query.NATMatch` | `nat` 的 `mappings` 包含转换前后的流量、出口和首条命中规则 |
| 方案、审批、执行回执 | `design.Plan`、`planfile.Document`、`deploy.Receipt` | 工单引用绑定物理成员的审批制品，`change` 按摘要审阅、执行和核查回读 |
| 收敛、迁移 | `converge.Finding`、`migrate.Result`、`migrate.Fidelity` | `converge` 给出发现和配置依据，`migrate` 给出每项的翻译结果与保真度 |

`netops-cli` 和 `net-mcp` 均从 Firemon 的 `operator` 包接入。独立 CLI 与 operator 的机器契约及逐字段迁移见 [JSON v2](docs/cli-json-v2.md)。
