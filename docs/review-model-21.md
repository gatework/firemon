# Firemon 全项目审查与模型 21 升级清单

## 一、总体结论

审查基线为 2026-12-27 的远端主分支 `efe7030`，对应 `v0.32.0`。覆盖 `go list ./...` 列出的 31 个包。以错误放通、错误确认、历史证据污染当前状态为优先级，沿一次工单从采集到复核追踪，使用合成配置、独立逐包判定器、模拟设备和本机 HTTP 服务复现。各包检查深度不同，下表区分本轮修改和原有测试覆盖。

最值得关注的案例是首条拒绝引用一个只有描述的 PAN-OS 地址对象，后面跟一条允许规则。原实现连严格模式也会返回放通。另一个案例中，云端回读早于本次写入一小时，但配置指纹相同，原实现就给出已确认。二者都能产生看似完整的 JSON，调用方单靠检查退出码无法发现错误。

本轮把三个判据落实到对应业务模块。

1. **策略能否判定**。只有排除了所有可能先命中的规则，才允许后续规则确定结果。明确区分协议号、端口、应用和求值前提。
2. **证据能否复用**。当前环境、物理成员、会话、来源和时间均须满足用途。历史资料保留追溯价值，提升为当前观测要通过额外校验。
3. **操作能否确认**。审批、命令发送、设备提交、配置回读、真实流量各自取证。上一阶段成功不能替后续阶段作证。

## 二、逐模块发现与验证

**P0 表示会改变放通、清理、写入或确认结论。P1 表示证据、范围和恢复可靠性问题。P2 表示交互与维护问题。** 严重度用于本轮排期，未据此推断生产事故发生率。

### P0　判定与变更

| 路径 | 旧行为及影响 | 修改和复现入口 |
| --- | --- | --- |
| `firemon`、`vendors/paloalto`、`vendors/hillstone`、`internal/oracle` | 缺值地址被当成空集。非法点分掩码可能被截成主机，排除条件被缩小。带接口作用域的 IPv6 主机会丢失接口。 | [地址对象](../vendors/paloalto/parse.go)延迟到声明结束检查。[StoneOS](../vendors/hillstone/address.go)要求消费完整地址项。[HostEntry](../address.go)拒绝丢弃作用域。见 `TestIncompleteAddressNeverSettlesAccess`、`TestHillstoneMalformedMaskFirstMatch`。 |
| `intake`、`vendors/aliyuncloudfw`、`internal/cli` | SDK 将 `80,53` 作为两个协议号。TCP/80 明确拒绝却给出全部放通。CLI 的 `proto/47` 也可能在重建申请时变成 TCP/47。ANY 端口组遇首项全范围就跳过余下的非法条目。 | [Intent.Services](../vendors/aliyuncloudfw/compile.go)复用 [intake.ParseService](../intake/service.go)，查询、规划、日志过滤共用口径。所有组成员都要校验。见 `TestIntentPortList`、`TestIntentInheritsProtocolLikeOperatorInput`、`TestCloudServicePreservesProtocolNumber`、`TestAnyProtocolChecksWholePortBook`。 |
| `adapter/aliyun`、`vendors/aliyuncloudfw` | 同地域另一台开启的 VPC 防火墙、孤立引流记录、两个不同 NAT 代理均可能满足旧判据。 | 在[采集](../adapter/aliyun/coverage.go)时把资源关系写入 `parent_id` 并纳入指纹。直连实例、CEN 组、中转引流、NAT 代理分别核对。SDK 的引流列表只返回策略 ID，父设备取自经核对的请求。见 `TestBoundaryProtectionIdentity`、`TestTransitDiversionBindsToCollectedFirewall`。 |
| `internal/workflow` | 旧快照或未来快照可能通过写前校验，或使已发送的操作误报成功。 | [在线采集](../internal/workflow/cloud_snapshot.go)统一检查目标、完整性、上下文和本次调用时间窗。已发送而未证实的操作保持待复核，只按执行 ID 回读。见 `TestCloudLiveObservationWindow`，断言写前拒绝为零次发送，写后失败到复核全程恰好一次发送。 |
| `deploy`、`adapter/netconnector` | 自定义候选配置驱动的提交返回空错误但缺确认时，SDK 仍可确认命令并额外调用保存。内置连接器已有独立防护。 | [部署会话](../deploy/session.go)检查初始事务，固定本次提交的尝试与确认状态。证据缺失时写入、持久化均未确认，不补发、不追加保存。见 `TestNativeCommitRequiresIndependentEvidence`、`TestNativeCommitRejectsPriorTransactionEvidence`。 |
| `converge` | 接口绑定了未独立声明的安全域。外部清理报告要求删除唯一许可时，验证可能遍历零个域对并通过。 | [清理证明](../converge/verify.go)纳入有效接口域。适用域对为空时报错。见 `TestCleanupChecksInterfaceZonesMissingFromZoneDeclarations`。 |

### P1　来源、恢复和解释

| 路径 | 检查结果与处理 | 回归依据 |
| --- | --- | --- |
| `configuration`、`adapter/filestore` | [观测校验](../configuration/observation.go)核对回执、配置维度和命令的显式身份。相同摘要不能把另一会话的 HA 或 DNS 探针挂到本次配置。原始采集回执保存匹配身份与采集 ID，归档副本保留不利身份信息。 | [来源测试](../configuration/provenance_test.go)覆盖会话错配、冲突回执、归档重开、旧来源与厂商不符。 |
| `configuration`、`internal/bootstrap`、`adapter/yamlfile` | [托管归档](../configuration/set.go)重新核对环境及共享缓存路径。保留备份时，取消采集仍在有时限的独立上下文中写终态回执，中断批次不发布。独立 SDK 存储仍可使用。 | `TestManagedArchiveRejectsMixedProfiles`、`TestManagedArchiveRechecksExistingPath`、`TestInterruptedCollectionRecordsAttemptWithoutPublishing`。 |
| `configuration`、`internal/workflow` | 复用、回退、来源缺失、身份不可用、厂商冲突和解析失败均无资格替换实时缓存。新导入的未来云观测标记为 `fixed_only`，即使时钟后来追上也不自动晋升。 | `TestImportedProvenanceCannotRefreshCache`、`TestVendorConflictPreservesArchiveWithoutReplacingCache`、`TestFutureImportDoesNotShadowCurrentPolicy`。 |
| `query`、`access`、`adapter/dns` | [DNS 判定](../query/dns.go)保留同时排除早期拒绝的双侧证据，排除无关服务。时段已生效而用户未知时，[报告](../access/premise.go)只列实际依赖的前提。保留现有 DNS 适配器。 | `TestDeviceDNSExcludesBothSidesOfEarlierDeny`、`TestPremiseOnlyReportsInactiveSchedule`。 |
| `planfile`、`design` | 封存端已有来源互斥要求，[解码端](../planfile/planfile.go)现同步拒绝同时含环境绑定和独立配置来源的审批，防止重放时切换来源。保留设计模拟及额外许可检查。 | `TestDecodeRejectsConflictingObservationSources` 及原有设计、重放测试。 |
| `migrate`、`platform` | 编译后集合相等可能掩盖虚拟系统、共享声明、标签或描述改变。[迁移复验](../migrate/verify.go)逐项比对并在超出本地声明范围时提示未验证。 | `TestReadbackChecksPolicyNamespaceAndObjectMetadata`。 |
| `adapter/aliyun` | [流量日志](../adapter/aliyun/logs.go)显式解析目的端口和起止时间，缺失或非法的数字不能被静默当成零。 | `TestLogRequiresExplicitTupleAndTimes`。 |

### P2　接口与工程治理

- `cmd/firemon`、`internal/cli` 和 `operator` 共用结果版本约定。启动失败和命令执行失败共用 [BindResultSchema](../internal/cli/output.go)。二进制测试逐项检查四个变更动作的操作名、请求 ID、退出码和错误字段。日志保留在诊断通道。
- [托管操作测试](../operator/operator_test.go)验证 `read`、`plan`、`collect`、`sensitive_read`、`verify` 的区分及人工执行入口，验证传入严格或推断模式后的输出。常驻 AI 按 `read` 和 `plan` 配置，默认传 `strict=true`，显式请求推断才传 `false`。采集、工件审阅和回读分别授权。具体身份由宿主分配，本仓未改宿主配置。
- `traffic`、`inventory` 复核集合运算、地址转换后的多跳关联和成员归属。`audit`、`catalog`、`hits`、`health` 复核对象引用、规则顺序、HA 计数和证据不足时的评分。以上沿用现有实现和回归用例，没有新增业务改动。
- [架构规则](../architecture.yaml)将云策略包的本地依赖限定为领域根包、`traffic` 和 `intake`。复用 NetOps 回执、存储、错误与操作契约，沿用 Cobra、标准库上下文和既有日志设施。没有新增 Go 依赖，也没有让根模型承担 I/O。

## 三、验收与升级

### 复验关键路径

在仓库根目录执行。环境使用 Go 1.27.5，关闭工作区替换。所有样例数据均可离线复现，完整检查中的依赖检查可能需要网络。

```sh
export GOWORK=off
go test -count=1 ./vendors/paloalto ./internal/oracle -run 'TestIncompleteAddressNeverSettlesAccess|TestHillstoneMalformedMaskFirstMatch'
go test -count=1 ./vendors/aliyuncloudfw ./internal/workflow -run 'TestIntent|TestBoundaryProtectionIdentity|TestCloudLiveObservationWindow|TestFutureImport'
go test -count=1 ./configuration ./deploy ./planfile ./converge ./migrate ./operator
make check
```

2026-12-27 在 macOS arm64 上执行 `make check` 通过。工程标准、格式、依赖一致性、`go vet`、lint、34 条架构规则、31 个包的竞态与随机顺序测试、依赖漏洞检查、10 个模糊测试目标和 CLI 二进制验收均通过。另将 28 个新增顶层测试随机排序重复执行两次，56 次全部通过。

每个模糊测试目标只运行 10 秒，最终一轮 `FuzzTranslate` 只执行 10 次。迁移覆盖仍主要依赖确定性的回读测试，建议单独增加多厂商迁移语料和长时间测试。复核模型切换时另看 `TestOlderModelIsRebuiltFromTheArchivedInputs` 与 `TestStore_StaleModel`。

### 二进制抽查

在独立临时 HOME 中运行已构建的 `firemon`，仅提供合成文件。逐次解析 stdout 为单个 JSON，检查请求 ID 和结果版本。物理用例使用包含接口、虚拟路由和安全域的 PAN-OS 配置，云端用例使用 [internet-in.json](../testdata/cloudfw/internet-in.json)。

| 操作 | 已观察到的结果 | 退出码 |
| --- | --- | --- |
| 配置尚未初始化时分别指定四种 `change` 动作 | `invalid`，保留 `firemon.change.plan`、`show`、`apply`、`verify` 对应完整操作名 | 2 |
| 前置拒绝引用缺值地址，后继许可。分别使用严格模式和默认模式 | 两次均为 `needs_review` 与 `indeterminate`，模式分别为 `strict` 和 `inferred` | 4 |
| 办公地址访问云端 `80,443` | `partial`，TCP/443 命中拒绝 | 3 |
| 同一地址对仅查 `443` | `denied` | 3 |
| 同一地址对仅查 `ip/47` | `allowed`，命中云表缺省动作 | 0 |

### 操作顺序与剩余风险

1. 先停旧写入端，用原版本复核未决操作，保留原始配置、回执、审批及日志。无法确认是否已经写入时，保持待复核，禁止通过重新提交来试探结果。
2. 模型 21 会改变部分异常地址的解释。旧物理缓存按原文重建，历史 ID 用于追溯。重新生成并审阅待执行的物理计划和整单。缺少来源或明确返回身份不可用时按[接口迁移说明](cli-json-v2.md)补证。
3. 对 NAT、CEN 和中转防火墙重新采集并检查资源归属。旧云端索引没有导入时钟偏差记录，无法追溯全部历史时钟异常。对有疑问的旧表使用已核实的固定观测或重新建立可信基线。复核旧申请中的数字列表，按新证据重新生成方案。
4. 上线前用受控设备和真实脱敏配置补做验证。重点检查主备切换、设备时钟、变更后的保存或提交、云端引流与真实会话日志。本轮未使用私有配置语料，未连接真实设备或云账号，未在下游 MCP 服务上做联调。离线复验通过仅代表用例范围内的行为。
