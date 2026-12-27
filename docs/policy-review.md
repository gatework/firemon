# 防火墙策略运维审查记录

2026-12-26 · 模型 20 · 查询、设计、下发与只读复核

## 模型 20 的清理和评分变更

`firemon audit --candidates` 把静态引用与清理资格分开。PAN-OS 的共享对象、遮蔽共享声明的本地对象、动态组和无法原样还原的声明需要人工复核。如果策略或其他配置引用了动态地址组，离线分析无法排除任何本地地址或组是其成员，包括未打标签的地址。保留的组也会保护它的直接和间接成员。SDK 调用方可通过 `fw.References().CleanupIssue(ref)` 查看原因。审批时重新核查清理资格，并校验原生命令目标及回退内容。合成配置的回读验证见[清理审批测试](../planfile/cleanup_test.go)。实际设备仍须验证候选配置和提交后的回读。

升级后从原始配置重新解析快照。旧审批仅供检查，重新生成并审批计划。PAN-OS 共享作用域、标签、描述、动态过滤条件及设备时区证据参与基线校验。标签顺序和重复标签不改变指纹。调用方从 `design.DefaultRiskPolicy()` 获取每次评审独立的配置，用 `plan.PreviewWithPolicy(fw, policy)` 应用自定义阈值。默认网络宽度只对短于 IPv4 /16 或 IPv6 /48 的前缀告警，任一地址族覆盖全部地址时单独报告高风险。

`firemon audit --score --json` 按规则位置和对象种类与名称去重。禁用且永不匹配的规则仅扣一次分，闲置且为空的对象同理。分母排除预定义对象。宽泛规则的零命中记录不会覆盖未开日志的独立发现。计数器按成员、策略基线和虚拟系统归属。同一管理地址的多个别名不能充当相互独立的 HA 成员。

| `score_reason` | 含义与处理 |
| --- | --- |
| `no_rules` | 没有规则，先确认导出范围和虚拟系统。 |
| `incomplete_configuration` | 策略或转发配置存在阻断判定的缺口，检查采集及解析诊断。 |
| `incomplete_analysis` | 比较达到计算预算，调整预算后重做审查。 |

上述情形均返回 `score: null`，设备不参与优先级排序，命令返回 4。SDK 的 `health.Assess` 返回 `*health.Score`，读取分值前检查空指针并用 `counts.ScoreReason()` 获取原因。详见[评分回归测试](../health/health_test.go)。

## 第一轮　从工单看整条调用链

值班人员默认给出源 IP、目的 IP 和服务端口。他需要先看现状，知道哪一跳、哪条规则决定了哪些流量，再判断是否需要变更。审批人要能逐项复验改动范围。执行人需要知道发生了哪些写入，哪些结果还没确认。审查以这三个问题串联 31 个包，重点跟踪下面的调用路径。

| 环节 | 主要包 | 应保持的约束 |
| --- | --- | --- |
| 受理 | `intake`、`internal/cli` | 保留方向。裸端口默认 TCP。独立服务目标分行回答，明确绑定的应用与端口同时生效。 |
| 核查 | `vendors`、`firemon`、`traffic`、`query`、`inventory`、`access` | 按设备顺序处理首条命中，含拒绝。每跳保留入站、策略和转发报文，将结果还原到原始客户端。 |
| 设计 | `design`、`converge`、`planfile` | 现状可列出推断前提。变更须证明整个申请成立，新增放通在申请内，显式拒绝例外单独审阅。 |
| 下发 | `deploy`、`adapter`、`internal/workflow` | 默认预演。核对成员、基线、审批及历史。区分命令发送、持久化、回读和实际流量。 |

首条命中与旧 Perl 搜索器的差异见 [ADR 0003](adr/0003-ordered-first-match.md)。设备规则顺序可对照 [PAN-OS Security Policy](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/policy/security-policy)。应用的标准端口依赖设备定义，参见 [PAN-OS application-default](https://docs.paloaltonetworks.com/ngfw/administration/app-id/application-default)。域名查询还要分别核对客户端的连接地址和对应设备的 FQDN 缓存。推断与严格验证的边界见 [ADR 0017](adr/0017-determinate-verdicts-with-premises.md) 和 [ADR 0022](adr/0022-service-targets-and-policy-replay.md)。

## 第二轮　按模块复现和修复

优先级按运维后果划分。P0 可能错误放通或重复写入，P1 会污染工单判断或阻塞恢复，P2 影响核对效率和可维护性。下表列出模型 19 修复的反例及回归入口。

| 优先级 | 触发条件与修复 | 回归入口 |
| --- | --- | --- |
| P0 | 月末第 31 日恰逢某个星期、未来绝对窗口、夏令时回拨都可能漏掉拒绝。以有效期分段，枚举当地日历与时刻边界。无法证明时停止设计。 | [PolicyTimes](../policytimes_test.go) |
| P0 | PAN-OS 列表未闭合、PBF 对象无法确定、NAT 未知条件和应用空成员可能掩盖在先策略。禁止放宽不完整条件，判定只覆盖可能相交的流量。 | [策略解析](../vendors/paloalto/review_test.go)、[PBF](../vendors/paloalto/pbf_test.go)、[查询](../query/target_test.go) |
| P0 | 申请与原路径不一致、跨基线重放、清理合并禁用或过期规则会扩大权限。校验定位时的设备、时间、区域、服务和具体成员，验证合并前后的访问集合。 | [定位](../inventory/plan_test.go)、[合并](../converge/plan_test.go)、[迁移](../migrate/verify_test.go) |
| P0 | 切换日志路径可能绕过物理成员或云账号的未决记录。绑定单一写入根，检查已登记历史，云回退验证双向关联。 | [日志根](../adapter/filestore/journals_test.go)、[云记录](../internal/workflow/cloud_journal_test.go)、[物理恢复](../deploy/recovery_test.go) |
| P1 | 应用组内部分放通的证据丢失，或下一跳将同名应用重新解释成组。保留原组及实际成员，无法映射则待复核。 | [应用成员](../access/resolution_test.go) |
| P1 | 设备 DNS 缓存与客户端地址混用、旧记录替代缺失有效期的回执会错误判断拒绝。按物理成员、视图和观测校验，错误和过期时不推定有效。 | [同会话](../adapter/netconnector/role_test.go)、[取证与快照](../internal/cli/device_dns_test.go) |
| P1 | 后续工单复用了新服务却缺失前序依赖。导出跨行依赖及单独确认的分段，发布失败回收本次新增文件。 | [CSV 和审批](../internal/cli/scope_accept_test.go)、[SDK](../deploy/scope_test.go) |

以下问题已在 v0.27.0 修复，本轮再次执行回归测试。

| 优先级 | 触发条件与修复 | 回归入口 |
| --- | --- | --- |
| P0 | 直接计算策略集合时传零时刻，可能跳过正在生效的拒绝规则。统一使用引擎时钟，同时判断 DNS 证据有效期。 | [TestPolicySpaceDefaultsToEngineClock](../query/engine_test.go) |
| P0 | PAN-OS 转义引号吞掉后续条件，截断行留下半条策略。修正词法边界，拒绝未闭合输入。两种设备解析不完整的时间条件时均保留可能先命中的拒绝。 | [PAN-OS 引号](../vendors/paloalto/review_test.go)、[PAN-OS 时间段](../vendors/paloalto/application_test.go)、[StoneOS 时间段](../vendors/hillstone/accuracy_test.go) |
| P0 | 修改已验证的方案或复用旧基线，后续工单可能据此判断已开通。逐步重放到实际评估成员，未变化的跳也重验时效。 | [TestAppliedVerifiesResult、TestAppliedVerifiesUnchangedHop](../inventory/applied_test.go) |
| P0 | 物理下发的独立复核回执缺失或摘要与实际回读不符，旧审批仍可重复发送。云端结果丢失也有同类风险。绑定原审批、独立发送记录和回读证据，缺失或矛盾时阻止再次写入。 | [TestRetryRequiresBoundReadback](../deploy/reconciliation_test.go)、[TestCloudReceiptCannotDisappearOrLoseConfirmation](../internal/workflow/cloud_receipt_test.go) |
| P1 | 查询和设计间跨过时间边界，或调用方修改传入切片，导致同一申请前后不一致。固定一次核查时刻，在入口保存拓扑和 DNS 应答副本。 | [TestSingleTargetObservation、TestAnalyzerOwnsOptions](../access/replay_test.go)、[TestInventoryRetainsProtection](../inventory/applied_test.go) |
| P1 | CSV 源目表头颠倒、应用列写入描述列，或首单编号为 `ticket`。校验识别出的表头列序，保留有效数据行。 | [TestTicketInputLimits](../internal/cli/batch_input_test.go) |
| P1 | 清理策略可能改变尚未识别应用时的首条候选。核对有序候选与最终落入的规则，证据不足时拒绝清理。 | [TestCleanupPreservesUnresolvedApplicationDecisions](../converge/verification_test.go) |
| P2 | 65 对端点各有两个独立目标时，第二页重复编号。按端点对分页，按流量行编号，末页显示 1 对、2 条流，行号为 129 和 130。 | [TestServicePageCountsEndpointPairs](../internal/cli/search_report_test.go) |

v0.27.0 按职责拆分了 12 个超过 500 行的非测试文件。编译 NAT、计算请求覆盖、恢复归档、校验收敛方案及格式化命令行输出各有独立入口。`planfile` 通过 `access.Scope` 复用运维报告中的申请坐标。设备语法仍限制在各自厂商包中。库存按请求固定时钟时复用只读索引，批量回放传递调用方的 `context.Context`，直接使用已验证的编译结果。

## 第三轮　交叉复核与验收

[模型 19 分段与复核决策](adr/0023-verified-scopes.md) 给出完整放通、部分放通和证据不足时的处理方式。用同一组合成工单调换目标顺序，再核对范围、命中成员、命令和依赖。单独复核已过期变更的持久化证据，禁止将复核转成重新执行。检查模型迁移时，旧方案应能查看，无法进入新模型下发流程。

1. **跨行交叠。** 同一来源、目的和 UDP/53，第一行仅申请未知应用，第二行申请整个端口，第三行更换源地址。第二行生成的任意应用规则会一并放通第一行的未决请求。现在撤回第二行并重算第三行，分段文件只保留第三行的命令。见[端到端用例](../internal/cli/scope_accept_test.go)和[跨 NAT 核对](../access/batch_test.go)。
2. **最终配置相同，中途越权。** 在计划中插入临时放行后再删除，最终指纹可以完全相同。现在还会核对每一步的类型、内容、顺序、回退成员、拒绝例外及各段基线。独立回读也验证审批范围。[方案回放反例](../design/replay_scope_test.go)
3. **路径待确认，应用语义丢失。** 未定位设备和云边界发现失败时，报告仍保留明确的应用条件，分开显示 `443,app:ssh` 两个目标，避免误读为 `443 --application ssh`。[物理路径](../access/replay_test.go)与[云边界](../internal/cli/cloud_discovery_test.go)
4. **人工恢复完成，账号仍阻塞。** 回退已确认一部分，下一步明确未发送。核对原始审批链、发送记录和现场完整基线后，允许只读认定控制面恢复。缺任一关键证明时继续阻塞，不能自动续发。[恢复正反例](../internal/workflow/cloud_restore_test.go)

本轮在 Go 1.26.12 和 1.27.5 下分别通过 `GOWORK=off make check`，包括 31 个包的竞态与随机顺序测试、30 条架构规则、静态检查、漏洞扫描、10 组模糊测试和离线二进制验收。上一轮单独在 Go 1.27.4 下运行 `govulncheck` 命中 4 项标准库问题。构建时应使用已修补的工具链。

在 Go 1.27.5（darwin/arm64）上，用[同一组合成数据](../access/targets_test.go)合并单台设备的 128 个目标。每次合并的分配量中位数从 v0.27.0 的 20,680,592 字节降至 356,234 字节，分配次数从 384 次降至 25 次。旧版仅适配函数参数。这个基准只衡量路径证据合并，不含设备采集和策略求值。复测命令为 `GOWORK=off go test -run '^$' -bench '^BenchmarkJoinTargetEvidence128$' -benchmem -benchtime=200x -count=3 ./access`。

以下离线例子可复核批量工单的依赖关系。使用仓库内的合成配置和临时目录，管理地址只用于标识审批目标。

```sh
dir=$(mktemp -d)
cat > "$dir/tickets.csv" <<'EOF'
ticket,198.51.100.9,172.16.0.10,443
T2,198.51.100.9,172.16.0.10,4443
T3,198.51.100.9,172.16.0.10,4443
EOF
GOWORK=off go build -o "$dir/firemon" ./cmd/firemon
"$dir/firemon" search --vendor hillstone --host 192.0.2.1 \
  --device-config vendors/hillstone/testdata/basic.conf \
  --file "$dir/tickets.csv" --plan-out "$dir/orders" --json
```

预期退出码为 3。首行工单号 `ticket` 被保留，TCP/443 已放通。T2 当前被拒绝，得到已验证的变更。T3 在模拟中放通，`depends_on` 指向 T2。目录中生成一个成员方案和一份工单。CSV 和 Go 调用见[迁移说明](cli-json-v2.md)，人工恢复步骤见[云端运维](aliyun-cloudfw.md#部分回退后的人工恢复)。

离线回放验证配置语义和回执状态。真实环境还需确认采集新鲜度、设备版本、HA 角色与实际流量日志。历史记录若缺少独立发送证据，应先核对原始审计记录，不能从空目录推断从未执行。
