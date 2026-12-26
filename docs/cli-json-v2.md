# Firemon 的 Go 接口与 CLI JSON 迁移

页面后端可以直接导入 Go 模块。支持离线输入的命令沿用相同的查询与设计代码。运行示例会创建临时 StoneOS 备份，核查拒绝规则、出站 PAT，生成设备审批包并回放变更和回退脚本。见[可执行示例](../configuration/example_test.go)。

## search v3 和模型 18

查询、批量、在线查询及 operator 的搜索入口使用 `firemon.search.v3`。其他命令保留各自的 v2 契约。先读信封的 `schema`，再按 `result.target_kind` 区分物理设备、云表和混合拓扑。批量返回工单列表。下方的 v1 到 v2 对照表保留历史迁移信息。

| 读取位置 | 用法 |
| --- | --- |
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

升级前停止旧写入端，在旧版本核对未决执行并保留原始日志。NetOps v1 私有数据根新增 `v1` 目录。旧库保留给原版本查询，禁止新旧写入端共用存储。新版本重新采集或导入备份，在模型 18 下重新生成并审批待执行方案。详见 [NetOps v1 切换手册](https://github.com/gatework/netops/blob/v1.1.0/docs/v1.md)。

## 从配置到方案

| 运维操作 | Go 接口 | CLI |
| --- | --- | --- |
| 读取当前运行配置 | `configuration.Collect` 接收设备清单与配置读取器 | `firemon collect` |
| 导入备份、重开快照 | `configuration.Archive.Import`、`OpenSnapshotSet` | `firemon cache --import DIR`、`firemon snapshot --show ID` |
| 检索对象和引用 | `catalog.New`、`Find`、`Lookup`、`References`、`ReferencedBy`、`ExpandMembers` | `firemon config --objects --kind service --service 22 -v` |
| 核查当前通断 | `access.NewAnalyzer(set.Inventory).Evaluate` | `firemon search --src IP --dst IP --service PORT --no-design` |
| 核查并设计放通 | `Analyzer.Plan` 返回 `access.Proposal` | `firemon search --src IP --dst IP --service PORT --plan-out DIR` |
| 查询 NAT | `set.Inventory.LookupNAT` 接收 `inventory.NATQuery` | `firemon nat --ip IP` |
| 审阅、保存基线 | `planfile.Document`、`filestore.StorePlan`、`filestore.LoadPlan` | `firemon change --show FILE`、`firemon change --plan` |
| 下发和只读复核 | `deploy.Deployer.Deploy`、`deploy.Deployer.Verify` 返回 `deploy.Attempt` | `firemon change --apply DIGEST --confirm DIGEST`、`firemon change --verify ID` |
| 策略收敛、配置翻译 | `converge`、`hits`、`migrate.TranslateContext` | `firemon audit --candidates`、`firemon migrate --to VENDOR` |

快照固定成员、HA 声明与观测、区域网段、原文、解析模型、时区和服务表。设备采集时间和文件导入时间分别记录。旧快照缺少的上下文会列入证据缺口。PAN-OS 多虚拟系统导出的对象按虚拟系统分别索引。PAN-OS 提交能力和转人工条件见[执行说明](operations-lifecycle.md)。

查询每个包时，设备按原生表序取首条命中的规则。不同端口可以命中不同规则，同一前缀也可以由内网与出口设备分别保护。变更只面向需要调整且通过重放验证的成员。单一服务目标仍有待核实流量时，`pending_scopes` 记录其范围，独立验证通过的成员可有自己的 `artifact`。混合服务申请须全部目标通过合并复验才能导出。

当 `flows[].explicit_applications` 缺失或为假时，`applications` 中的推断值只解释当前判定。端口申请未限定应用，设计须覆盖端口上的任意应用。已有规则仅允许推断应用时，该流量可同时出现在 `devices[].allowed` 和 `devices[].added`，后者用于补足申请范围。用 `--service 443 --application ssl` 可将申请限定为该端口上的 SSL。

## SDK 升级与共用执行记录

1. 从审批文件解码 `*planfile.Document`。需要由 CLI 接手查询或复核时，用 `filestore.StorePlan(ctx, root, doc, binding, cfg)` 存下审批与原始基线。两端共用 `filestore.OpenExecutions(root)` 和物理设备租约。保留目录的私有权限，里面含有配置原文。
2. 用 `doc.ReplayContext` 重建计划。调用 `deploy.New` 时提供会话、渲染器、日志与 `deploy.Guard`。需要等历史检查后再取凭据时可用 `deploy.NewDeferred`。两者共用审批、物理身份、历史、基线、HA、命令、回读与持久化检查。环境绑定的审批须提供对应的 `Publication`，在写入前标记旧观测待核实，回读后刷新快照和环境归档。
3. 仅在操作者明确同意后，将已批准的完整摘要放入 `req.Confirm`，调用 `d.Deploy(ctx, req)`。返回的 `deploy.Attempt` 嵌入 `deploy.Receipt`。错误和回执可能同时存在。保存原下发的 `ID`，重复请求可从 `Origin` 找回它。
4. 用 `d.Verify(ctx, req, originalID)` 代替传入旧回执的独立复核函数。该方法从日志读取原审批对应的下发证据，禁止复用其他审批或复核 ID。复核不会重发命令。设备状态和本地归档结果分开判断。历史模型须先在原版本完成未决执行的核实，再升级写入端。

Go 接口中，`access.ClusterAssessment` 取代 `access.Firewall`，JSON 仍用 `firewalls`。命令行退出码 3 在代码中使用 `ExitFindings`。原 `deploy.Request.UnversionedPAN` 改为 `Unversioned`，是否允许无版本基线由已审阅平台决定。自定义 `deploy.Review` 与 `deploy.Executions` 实现须遵守当前接口，通常直接使用解码的文档和文件日志即可。

## v1 到 v2

新调用方读取输出信封的 `schema` 和 `result`。原有命令和业务参数可继续使用。审批包、工单和执行回执有独立的持久化格式。旧模型的审批可用 `change --show` 查看，执行前须用模型 18 重新生成并审批。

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
