# Firemon 的 Go 接口与 CLI JSON 迁移

页面后端可以直接导入 Go 模块。支持离线输入的命令沿用相同的查询与设计代码。运行示例会创建临时 StoneOS 备份，核查拒绝规则、出站 PAT，生成设备审批包并回放变更和回退脚本。见[可执行示例](../configuration/example_test.go)。

## 从 v0.32.0 迁移到模型 21

策略模型与机器输出版本分别管理。模型 21 重建物理配置解释，旧审批只能追溯，待执行的方案和整单需重新生成并审批。按[升级清单](review-model-21.md)处理旧缓存与云端证据。

- 启动阶段的配置错误保留已解析的变更动作。例如 `change --plan --json` 返回 `operation=firemon.change.plan`、`result_version=5`、`status=invalid` 和 `issues`。
- 新增归档证据缺口 `observation_source_unavailable` 和 `identity_unavailable`。前者表示带观测时间的历史记录未保留来源，后者表示采集身份未能确认。保留原始证据，重新采集或从带来源和身份依据的备份重新导入。
- 云端 `snapshot list` 的 `fixed_only=true` 表示入库时刻早于观测时刻。此记录只供按 ID 追溯。关联资源新增 `protection[].parent_id`，见[云端操作指南](aliyun-cloudfw.md)。

## 从 v0.29.0 迁移到模型 20 和 v5 输出

CLI 与 MCP 统一返回 `schema=gatework.operation.v2`。用 `request_id` 关联单次请求，用 `operation` 和整数 `result_version` 选择解码器。失败响应也保留操作标识和版本。设备来源从 `evidence` 读取。

`firemon.search`、`firemon.change.plan`、`firemon.change.show`、`firemon.change.apply`、`firemon.change.verify`、`firemon.order.verify` 的 CLI 结果版本为 5。审计、健康、收敛和清理方案为 3，其余 CLI 业务命令为 2。MCP 操作保留自己的名字，例如 `firemon.search.plan` 也返回版本 5。只返回人工操作指引的工具使用版本 1。先读信封，再按 `result.target_kind` 区分物理设备、云表和混合拓扑。批量返回工单列表。

### 如何读取查询结论

人用 CLI 的缺省模式为带前提推断。严格核查使用 `--strict`。面向 MCP 的查询缺省严格，仅显式传入 JSON 布尔值 `false` 才允许推断。两种调用都应先检查信封的 `status` 和 `issues`。缺少必填流量字段时可用 `issues[].field` 和 `reason` 指引补充输入。遇到未知版本或未知状态应暂停自动处理。

| 读取位置 | 用法 |
| --- | --- |
| `evaluation_mode` | 物理查询为 `strict` 或 `inferred`。后者表示可推断，实际依赖的条件见 `premises` 和逐跳证据。云表按自身能力严格核查。混合查询分别检查 physical 与 cloud。CSV 逐行查看 report 或 error。 |
| `score` 与 `score_reason` | 健康报告无法评分时返回 null 和原因，禁止换算成 0 分或 100 分。 |
| `verdict` 与 `disposition` | 前者是当前策略的判断，后者决定工单是否需要变更或复核。已验证的拟议方案不会把当前拒绝改成放通。 |
| `evaluated_at` | 物理策略查询和规划共用同一核查时刻。未传 `--at` 时也会返回，设备采集时间另看配置来源。 |
| `targets[]` 与 `request` | 多目标时，以每个目标的 `service`、可选 `application` 配合共享请求参数求值。此时共享请求的 `service` 为 `none`。单目标继续读取 `request.service` 和 `request.applications`。 |
| `flows[]`、`flow_matrix.items[]` | `partially_allowed` 表示存在端到端放通的子集。应用默认端口可确定时有 `effective_service`。每页最多 64 个端点对，每个独立服务目标各占一行。 |
| `firewalls[].paths[]` | 每跳的 `original`、`policy`、`translated` 分别为入站、策略和转发坐标。策略路由按动作记录选择出口、`bypass_policy_route` 或成员级 `discarded`。 |
| `firewalls[].rules[]` | `matched_requests` 仅记录可确定归属的原始流量。按源、目的、服务和 `application_objects` 分别查看嵌套的 `matched_values`。依赖前提或可能先命中的策略单列。 |

CSV 按下列列序读取。前四列必填，末尾的可选列可省略，中间缺值要保留逗号。支持无表头输入，首张工单可以叫 `ticket`。使用表头时建议直接采用下例，识别出的表头列序错误会拒绝整份文件。

```csv
ticket,src,dst,service,from_zone,to_zone,until,description,application
T1,192.0.2.1,203.0.113.7,443
T2,192.0.2.1,203.0.113.7,"443,app:ssh"
T3,192.0.2.1,203.0.113.7,443,,,,,ssh
```

T1 申请 TCP/443。T2 将 TCP/443 和 SSH 分开核查。T3 只申请 TCP/443 上的 SSH。

Go 输入从 `intake.Parse` 取得 `input.BaseScope()` 和 `input.Targets`。用 `query.ForScope` 或 `design.ForScope` 传入共享条件，再调用 `EvaluateTargets` 或 `PlanTargets`。只接受一个目标的调用改用 `input.SingleScope()`，检查错误后传入单目标接口。可用 `intake.Options.Application` 指定与端口共同匹配的应用。自定义 PAN-OS 会话实现 `deploy.GuardedCandidateSession.LockCandidate(ctx, body)`，返回的事务用 `Commit(ctx)` 提交绑定的命令。

批量模拟用 `Inventory.AppliedContext` 取得下一份库存，失败时保留原库存。单设备模拟可用 `Plan.ApplyVerifiedContext` 重放并取得验证后的配置。无变更的方案也可以通过回放，执行前仍要检查 `Plan.Ready()` 并通过下发流程核对授权和现场基线。

升级前停止旧写入端，在旧版本核对未决执行并保留原始日志。NetOps v2 使用私有数据根下的 `v2` 目录。旧库保留给原版本查询，禁止新旧写入端共用存储。新版本重新采集或导入备份，在模型 20 下重新生成并审批待执行方案。详见 [NetOps v2 切换手册](https://github.com/gatework/netops/blob/HEAD/docs/v2.md)。

## 设备 DNS 与应用条件

常规查询输入源 IP、目的 IP 和服务。裸端口默认 TCP。`--dst api.example.test --resolve` 只解析客户端要连接的地址。用 `--service 443 --application ssl` 限定该端口上的应用，用 `--service 443,app:ssh` 分开核对两个目标。应用组的原始名称和 `application_member` 分别表示申请条件与本次逐跳核对的成员。

```sh
firemon collect --environment lab --select id=edge --device-dns
firemon search --environment lab --snapshot "$ID" --src 10.0.0.10 --dst 172.16.0.10 --service 443 --strict --no-design --json
firemon search --environment lab --live --device-dns --src 10.0.0.10 --dst 172.16.0.10 --service 443 --strict --no-design
```

`ID` 取本次采集的 `snapshot_id`。仅显式启用时，在读取配置的会话内额外执行 `show dns-proxy fqdn all`。现有设备回执可能缺少剩余 TTL，`evidence[].device_dns_issue` 表示该次采集无法提供证据。普通查询仅复用匹配的历史观测。运行配置变化、成员切换、时间超出有效期或证据冲突都会阻止复用。按 `--at` 做历史核查时，应选择相应快照。

离线证据使用 `search --device-dns-file cache.json`。配合 `--device-config` 时必须给出对应的 `--host`。用查询结果 `firewalls[].evaluated_member.evidence.fingerprint` 核对同一份配置的模型指纹。示例中需替换指纹、地址与实际取证时间。默认虚拟系统在模型中使用空字符串。

```json
{
  "members": [{
    "management_ip": "192.0.2.2",
    "virtual_system": "",
    "fingerprint": "<同一模型的配置指纹>",
    "records": [{
      "name": "api.example.test",
      "addresses": ["172.16.0.10", "172.16.0.11"],
      "observed_at": "2026-12-26T10:00:00Z",
      "expires_at": "2026-12-26T10:01:00Z"
    }]
  }]
}
```

一个记录应包含该名称当时的全部地址。有效期为左闭右开，取最早到期时间。缺失设备驱动时可导入已支持设备解析语义的完整证据。禁止把客户端解析结果填入设备记录。`firewalls[].paths[].device_dns` 列出相关的正向与排除证据。`dns_exclusions` 用规则 ID、序号、方向和域名说明哪条在先策略的地址条件被排除。不能把所有设备缓存都当成命中对象。

`query.DeviceDNSRecord` 迁移为 `firemon.DeviceDNSRecord`。可通过库存方法 `inv.WithDeviceDNS(observations)` 核对成员后取得新库存，或在 `configuration.Target.DeviceDNS` 上绑定 `*firemon.DeviceDNS`。`firemon.ConditionKinds` 由共享切片改为函数，调用 `firemon.ConditionKinds()` 或用 `kind.Conditional()`。

## 分段交付

1. `search --plan-out DIR --json` 仍以 `needs_review` 和 `disposition` 表达整单状态。`depends_on_lines` 使用原 CSV 行号，包含复用规则、对象和 NAT 引出的传递依赖。检查 `change_scopes` 与 `pending_scopes`。
2. 在 `change --show FILE --json` 的 `result.segment.tickets[]` 核对 `line`、`request_digest`、`depends_on_lines`、`verified`、`pending` 和 `review_issue`。一个成员的 `verified` 只表示本次在该设备改动的范围。`scope_digest` 与方案摘要不同，绑定同一成员、基线、全部重放步骤及未决信息。未出现 `segment` 的整单方案不接受第二份摘要。
3. 单独确认该范围后，执行参数为 `firemon change --apply "$DIGEST" --confirm "$DIGEST" --confirm-scope "$SCOPE_DIGEST" --plan-file "$FILE"`。确认值来自人工审阅，不能脚本自动回填。整单继续待复核，补齐条件后重新查询。分段不产生完整 `.order`。
4. Go 调用方保留 `Locate` 返回的原始轨迹，使用同一库存的 `PlanTraceContext` 和 `CombinePlansContext`。修改轨迹、换用其他库存或自行拼装计划会得到 `inventory.ErrTraceChanged` 等错误，须重新定位。组合前后都要检查计划验证状态。分段用 `planfile.SealSelection`，将 `*planfile.PartialOrder` 放入 `planfile.Selection.Segment`。`PartialOrder.Rows` 按顺序包含所有 `planfile.OrderRow`，每行附带原始 `Report`、输入摘要和行依赖。`first_step` 从 1 开始，`step_count` 对应审批文件中的连续重放步骤。申请范围取自分析器保留的 `VerifiedScopes()`，不能手填或从编辑过的展示字段取得。自定义 `deploy.Review` 必须实现 `ScopeDigest() evidence.Digest`，完整审批返回空值。

批量 SDK 在每行模拟后，把仍保留原始证据的 `[]*access.Assessment` 传给 `access.ReviewBatchContext`。返回值按行对应。对非空原因使用 `row.Withheld(issue)` 撤回本行交付材料，从原库存重算后续行并再次比对。禁止把序列化后再读入的报告当成规划依据。若模拟基线变化，只有未变化成员的设备 DNS 可以沿用。

旧版 `firemon.yml` 如果有顶层 `inventory`，把设备清单路径移至环境配置，或用 `topology` 声明防火墙拓扑。`--no-settings` 可用于隔离旧文件的临时离线核查。

## 从配置到方案

| 运维操作 | Go 接口 | CLI |
| --- | --- | --- |
| 读取当前运行配置 | `configuration.Collect` 接收设备清单与配置读取器 | `firemon collect` |
| 导入备份、重开快照 | `configuration.Archive.Import`、`OpenSnapshotSet` | `firemon cache --import DIR`、`firemon snapshot --show ID` |
| 检索对象和引用 | `catalog.New`、`Find`、`Lookup`、`References`、`ReferencedBy`、`ExpandMembers` | `firemon config --objects --kind service --service 22 -v` |
| 核查当前通断 | `access.NewAnalyzer(set.Inventory).Evaluate` | `firemon search --src IP --dst IP --service PORT --no-design` |
| 核查并设计放通 | `Analyzer.Plan` 返回 `access.Proposal` | `firemon search --src IP --dst IP --service PORT --plan-out DIR` |
| 查询 NAT | `set.Inventory.LookupNAT` 接收 `inventory.NATQuery` | `firemon nat --ip IP` |
| 审阅、保存基线 | `planfile.Document`、`filestore.Journals.StorePlan`、`filestore.LoadPlan` | `firemon change --show FILE`、`firemon change --plan` |
| 下发和只读复核 | `deploy.Deployer.Deploy`、`deploy.Deployer.Verify` 返回 `deploy.Attempt` | `firemon change --apply DIGEST --confirm DIGEST`、`firemon change --verify ID` |
| 策略收敛、配置翻译 | `converge`、`hits`、`migrate.TranslateContext` | `firemon audit --candidates`、`firemon migrate --to VENDOR` |

快照固定成员、HA 声明与观测、区域网段、原文、解析模型、时区和服务表。设备采集时间和文件导入时间分别记录。旧快照缺少的上下文会列入证据缺口。PAN-OS 多虚拟系统导出的对象按虚拟系统分别索引。PAN-OS 提交能力和转人工条件见[执行说明](operations-lifecycle.md)。

查询每个包时，设备按原生表序取首条命中的规则。不同端口可以命中不同规则，同一前缀也可以由内网与出口设备分别保护。变更只面向需要调整且通过重放验证的成员。单一服务目标仍有待核实流量时，`pending_scopes` 记录其范围，独立验证通过的成员可有自己的 `artifact`。混合目标可导出独立通过合并复验的部分。涉及未决范围或无法证明独立性时，保留待复核状态。

当 `flows[].explicit_applications` 缺失或为假时，`applications` 中的推断值只解释当前判定。端口申请未限定应用，设计须覆盖端口上的任意应用。已有规则仅允许推断应用时，该流量可同时出现在 `devices[].allowed` 和 `devices[].added`，后者用于补足申请范围。用 `--service 443 --application ssl` 可将申请限定为该端口上的 SSL。

## SDK 升级与共用执行记录

1. 用 `filestore.JournalEnvironment{Layout: layout, Name: env}` 创建环境入口。通过 `envJournal.Bind(ctx, "")` 绑定默认写入目录，首次选用自定义根时传 `bootstrap.VersionedDir(dir)`。用返回的 `journals.StorePlan(ctx, doc, binding, cfg)` 和 `journals.OpenExecutions()` 取代直接接受路径的包级函数。关闭返回的执行日志句柄。历史记录用 `envJournal.Resolve(ctx, versionedDir, ref)` 定位，只允许查看和按原执行 ID 复核。CLI 与 SDK 须使用相同的环境、私有目录与物理设备租约。
2. 用 `doc.ReplayContext` 重建计划。调用 `deploy.New` 时提供会话、渲染器、日志与 `deploy.Guard`。需要等历史检查后再取凭据时可用 `deploy.NewDeferred`。两者共用审批、物理身份、历史、基线、HA、命令、回读与持久化检查。环境绑定的审批须提供对应的 `Publication`，在写入前标记旧观测待核实，回读后刷新快照和环境归档。
3. 仅在操作者明确同意后，将已批准的完整摘要放入 `req.Confirm`。分段审批须由操作者另行确认范围并设置 `req.ConfirmScope`，然后调用 `d.Deploy(ctx, req)`。返回的 `deploy.Attempt` 嵌入 `deploy.Receipt`。错误和回执可能同时存在。保存原下发的 `ID`，重复请求可从 `Origin` 找回它。
4. 用 `d.Verify(ctx, req, originalID)` 代替传入旧回执的独立复核函数。该方法从日志读取原审批对应的下发证据，禁止复用其他审批或复核 ID。复核不会重发命令。设备状态和本地归档结果分开判断。历史模型须先在原版本完成未决执行的核实，再升级写入端。

Go 接口中，`access.ClusterAssessment` 取代 `access.Firewall`，JSON 仍用 `firewalls`。命令行退出码 3 在代码中使用 `ExitFindings`。原 `deploy.Request.UnversionedPAN` 改为 `Unversioned`，是否允许无版本基线由已审阅平台决定。自定义 `deploy.Review` 与 `deploy.Executions` 实现须遵守当前接口，通常直接使用解码的文档和文件日志即可。

## 历史迁移记录 · v1 到 v2

下表供解读历史响应。当前查询、变更和整单复核按本文开头的 `operation` 和 `result_version` 读取 `result`。导入带信封的计数结果只接受成功的新版 `firemon.hits.collect`、`firemon.hits.collect.cached`、`firemon.hits.import` 或 `firemon.hits.show`，要求版本 2 和匹配的成员证据。审批包、工单和执行回执有独立的持久化格式。旧模型的审批可用 `change --show` 查看，执行前须用当前模型重新生成并审批。

| 用途 | v1 | v2 |
| --- | --- | --- |
| 选择解码器 | `firemon.<command>.v1` | `firemon.<command>.v2`，例如 `firemon.search.v2`、`firemon.change.show.v2` |
| 流量裁决与后续处置 | 主要读取 `status`、`disposition` | 物理查询用 `verdict` 读取当前通断，`disposition` 读取工单处置，`review_issue` 读取复核原因 |
| 物理成员身份 | 使用显示名称或 `firewall` 推断设备 | 读取 `evaluated_member`。有 HA 归属时另有 `cluster_id` |
| 原生规则 | 命中记录中的 `rule`、`id` 或 `position` | `rule_id` 是设备原生标识，`rule_number` 是所在表中从 1 开始的显示顺序 |
| NAT 结果 | 从一个成员列表自行判断匹配状态 | `mappings` 记录已证实的首匹配，`candidates` 记录尚待核实的范围，`-vv` 提供 `rule_evidence` |
| 查下一跳 | 从 NAT 原文推断出口 | `first_matches[]` 内的 `egress_interface`、`egress_zone` 和 `policy_route_id` 指明实际采用的路径 |
| 计数导入 | 已保存的 v1 计数文件 | `hits` 可读取 v1 和 v2 两种已确认的计数结果 |

物理访问查询的 `target_kind` 为 `device`，云策略表为 `cloud`，跨边界路径为 `hybrid`。云查询保留账号、地域、边界、方向及命中策略 UUID。跨边界报告包含物理侧、交接判断和云端结果。CSV 每条申请在 `result[].report` 下保留自己的结果。

物理访问查询的 `resolutions` 按原始流量范围给出当前规则和处置方式，分页保留整单的结论。`block` 和 `config --ip` 的结果行可带 `coverage_gap`，表示对应范围仍需复核。此时命令返回 4。

`mappings` 按成员分组，每个条目包含所查地址在转换中的角色、规则标识、原始流量范围和命中路径。双向静态有 `bidirectional`，PAT 有 `port_translation`，同时转换两端的规则有 `rewrites_source` 和 `rewrites_destination`。动态地址池返回可分配的地址集合。会话实际租用的地址需要对应的运行记录。没有匹配时 `mappings` 是空数组，`checked_members` 给出核查数量。

每项首匹配的 `before` 和 `after` 保留原始及转换后的源、目的和服务。同时改写两端时，两种地址都可作为查询入口。`source_port_dynamic` 表示该路径使用源 PAT，实际分配的传输层源端口由会话记录确定。

对象标识涵盖设备、视图、虚拟系统、命名空间、类型及原生名称。按完整标识查引用，可区分同名的 shared 与本地对象。分页通过 `next_offset` 继续。对象的 `source` 标识原生声明、预定义值、推断或缺失依据，原文位于 `source.lines`。`ExpandMembers` 递归返回叶子成员、未解析引用和循环。

打开历史模型版本的快照时，Firemon 用归档原文、时区及服务表重建当前设备视图，并以 `historical_model_version_unavailable` 标记历史判定的证据缺口。历史快照 ID 和审批摘要保留原值。

## Go 调用方迁移

页面展示条件策略时，读取 `premises[].decisions[]`。每项给出 `outcome`，显式策略还带有完整的 `rule_id` 和从 1 开始的 `rule_number`。据此可以区分原生名称为 `(default)` 的策略和设备的默认动作，也可以原样显示含逗号的策略名。`decider` 保留为旧版展示文本。

通过 `set.Topology.Roster()` 可读取快照登记的全部物理成员。`set.Inventory.Clusters()` 列出有配置可用于策略核查的集群。采集快照使用同次采集观测到的唯一活动成员，角色证据不足时返回 `unconfirmed_ha_role`。文件导入使用登记角色，缺少主设备配置时报告相应证据缺口。导入清单中整组均未声明角色时，按成员名称选择第一份可用配置。

| 旧名称 | 当前名称及含义 |
| --- | --- |
| `firemon.SecurityRule` 声明、`firemon.Rule` 编译结果 | `firemon.SecurityRuleSpec`、`firemon.SecurityRule` |
| `firemon.DynamicNAT`、`firemon.StaticNAT` | `firemon.NATRuleSpec`、`firemon.StaticMappingSpec`，编译后为 `NATRule`、`StaticMapping` |
| `Config.DynamicNATs`、`Config.StaticNATs` | `Config.NATRules`、`Config.StaticMappings` |
| `Position()` | `RuleNumber()`。切片下标在访问切片时换算 |
| `inventory.Member.Active`、`RoleDeclared` | `DeclaredRole`，取 `inventory.RoleActive`、`inventory.RoleBackup` 或零值 |
| `inventory.Suggestion.DeclaredActive` | `DeclaredRoles`，按成员名读取登记角色 |
| `report` 中的整单结果 | `access.Assessment`，`NoFirewallTraversal()` 表示已证明流量无需穿越防火墙 |
| `planfile.Binding.Port`、`Zone`、`Services` | `SSHPort`、`TimeZone`、`ServiceOverrides` |
