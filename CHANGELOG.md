# Changelog

All notable changes are documented here, following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## v0.37.1（2027-01-01）

- 更新共享依赖 netops/v2 至 v2.19.0，与本轮 Gatework 命令行套件保持一致。

## v0.37.0（2026-12-31）

- 新增 `firemon review`。按原快照、对象和判定时间复查访问，核验成员身份及覆盖范围。
- 固定复核沿用原判定依据。未携带依据时标注按当前条件重评，策略匹配和端到端通信分开判断。

## v0.36.0（2026-12-29）

- 新增 firemon patrol，检查快照覆盖、HA 和可选关键流。配置判定与实际通信分开呈现，只有导入时间时保留缺证提示。

## v0.35.0（2026-12-28）

- 新增 `firemon search --offline --strict --explain`，按单条物理访问请求展示判定前提、实际流量和首命中。保留未知条件和解释截断标记，解释模式不生成变更。
- 合并并列最大命中数时避免重复计数，保留计数重置和时间冲突。访问结论沿用原判定逻辑。
- 接入 Gatework 目录布局 v4。运行配置采集使用统一额度、选择器与预览。独立工具和 NetOps 共用入口，审批与部署边界保持不变。升级时先核对原环境中的未决任务。

## v0.34.1（2026-12-27）

- 将语料复验临时文件限制在模块运行目录，增加目录归属回归，升级共享依赖。保持现有策略判定与审批范围。

## v0.34.0（2026-12-27）

- 修复空时间计划中断整份配置迁移的问题。引用空计划的规则保持禁用并进入复核，其他规则可继续翻译。
- 迁移草案按目标实际支持的接口和日志能力生成。无法保留的拒绝日志或转发设置会标明差异，目标命令回读逐项列出缺失、变化和新增的记录。升级后请重新生成迁移草案并复核差异。
- 新增 `make corpus-json` 和多批次离线回放，核对规则总数、快照、首条匹配、推断前提、NAT、变更审批、回退与迁移结果。区分裸备份和采集凭据的缓存语义。参阅[交叉验证指南](docs/corpus.md)。
- 策略模型仍为 21。现有 CLI 操作结果版本和设备执行权限保持不变。

## v0.33.0（2026-12-27）

- 策略模型升至 21。收紧 PAN-OS 缺值地址、StoneOS 非法掩码与 IPv6 接口作用域处理。旧物理方案和整单须重新生成并审批。见[全项目审查与升级清单](docs/review-model-21.md)。
- 核对配置回执、环境、来源和采集会话。取消采集后保留指定备份目录中的中断记录。回退、复用、缺少来源或解析失败的归档不会刷新实时缓存。
- 云策略查询、规划和流量核验统一服务解析。NAT、CEN 和中转路由增加父资源绑定，需重新采集并复核方案。在线回读须在本次读取时间内，导入时超前的观测只可按固定 ID 选择。
- 候选配置提交须取得本次事务的确认。拒绝多来源审批，补全清理涉及的接口安全域，并核对迁移后的虚拟系统、声明范围、标签和描述。
- 补齐 DNS 排除证据，修正生效时段的前提解释。CLI 早期配置错误保留具体变更动作。操作信封和结果版本保持不变。

## v0.32.0（2026-12-27）

- 统一策略采集、命中观测、变更计划和回执路径。使用可搬迁的批次引用，并单独保留最新尝试。
- 收紧配置与导出路径检查，显式选择证据目录。原有工单、审批和设备执行限制继续生效。

**目录切换要求**：默认根为 `~/.gatework`，可通过 `GATEWORK_HOME` 选择全新绝对路径。先停止旧写入者并保留只读副本。用新版 NetOps CLI 执行 `netops settings migrate --from-config DIR --dry-run --json` 预览配置。重新部署凭据并重建缓存，旧记录只用原工具查看。参阅[布局和迁移步骤](https://github.com/gatework/netops/blob/v2.4.0/docs/layout-v3.md)。

## v0.31.0（2026-12-26）

- CLI 与操作注册表接入 NetOps v2。按 `gatework.operation.v2` 解析操作标识、请求 ID、结果版本及状态。模型 20 和业务结果版本保持不变。详见 [JSON 迁移](docs/cli-json-v2.md)。
- 数据写入独立的 v2 目录。旧库只读保留，在原版本核对未决执行，重新采集或从可核验原始配置导入。重新生成待审批计划，人工核对确认摘要及适用的范围摘要。

## v0.30.0（2026-12-26）

- 策略模型升级至 20。旧模型待执行计划必须重建并重新审批。在途执行用原版本核对回执，保留旧库和原始配置，从备份重新导入或采集。
- 核查改进了多跳策略路由、地址转换、应用和时间条件的判定，复用同一核查时刻的设备 DNS 证据。保留 PAN-OS 共享对象和动态组信息，收紧清理与回退复核。
- 新采集与缓存共用观测校验，区分文件时间和采集时间。错误字段、日志和退出码采用统一约定，阶段日志写入 stderr。
- 查询、变更与工单复核 JSON 升至 v5，审计、健康和收敛升至 v3。查询增加 evaluation_mode，健康度无法评分时给出原因。参阅 [接口迁移](docs/cli-json-v2.md) 和 [Go 调用方迁移](docs/adr/0024-observation-and-operation-contracts.md)。

## v0.29.0（2026-12-26）

- 最低构建版本统一为 Go 1.27.0，CI 使用 Go 1.27.x。预编译包仅提供 macOS arm64 和 Linux amd64。

## v0.28.2（2026-12-26）

- 升级至 netops v1.2.1，修复并发首次打开同一环境库时，SQLite 切换 WAL 模式可能导致写入失败的问题。保留已有数据格式，无需迁移。

## v0.28.1（2026-12-26）

- 更新 netops、net-connector 和 expect。发行包提供 macOS arm64、Linux amd64 和 Linux arm64 版本。

## v0.28.0（2026-12-26）

- 升至策略模型 19。查询、变更和整单复核使用 v4 契约。旧审批只供查看。切换写入端前请按[迁移指南](docs/cli-json-v2.md)核对原执行和日志路径。
- 修复 PAN-OS 未闭合列表、应用组跨跳重解、策略路由和 NAT 不确定性、时段覆盖与预算耗尽时的判定。规则合并、迁移回读和组合计划增加范围与来源校验。
- 增加显式设备 DNS 采集和离线导入，区分客户端解析、成员缓存和剩余有效期。
- 批量报告给出传递依赖和 CSV 原行号。已验证分段支持独立范围确认，整单继续待复核。每个环境只允许一个活动日志根，增加原执行恢复和云回退关联检查。

## v0.27.0（2026-12-26）

- 修复时间段边界上查询和规划结论不一致、CSV 表头错位、混合服务分页重复编号。库存保留建库时的保护范围，批量工单逐步重验当前基线。详见[策略运维审查记录](docs/policy-review.md)。
- 方案回放核对操作顺序、回退内容和显式拒绝例外。物理与云端回执缺失或冲突时阻止重复发送。部分云回退可在人工恢复完整基线后进行[只读复核](docs/aliyun-cloudfw.md#部分回退后的人工恢复)。
- `search` 升至 `firemon.search.v3`。默认报告和只查询模式均列出逐项判定、命中策略和对象。端口与独立应用分开评估，`--application` 限制同一端口上的应用。Go 和 CSV 使用同一套服务目标。详见[迁移说明](docs/cli-json-v2.md)。
- 修正跨多跳 NAT 的部分放通和整段拒绝，保留每跳原始、策略和转发报文。StoneOS 双向静态转换优先。PAN-OS 保留 PBF 丢弃和跳过动作，解析静态应用组，按成员核对设备 DNS 缓存。
- 封堵和放通均复核实际经过的 NAT 路径及重复入口。PAN-OS 自动提交增加双锁、版本、命令预检与失锁保护。阿里云显式拒绝例外需要独立授权，写前重读核对完整前缀，写后使关联旧观测失效。
- 配置模型升至 18。StoneOS 无法解析的地址、内联服务和转发配置，PAN-OS 缺值或未知的匹配条件，均保留不确定性。区分拒绝响应及流量控制，无法还原原策略时停止自动扩展、合并或回退。旧审批可查看，执行前须在新模型下重建并审阅。
- 修正数字端口和协议的歧义、混合地址族的末尾拒绝判断、域名缺失路径及推断与严格判定的差异。CSV 上限为 4 MiB、1,024 条工单，显式 DNS 解析共享 32 个名称和 5 秒预算。
- CLI 和 SDK 共用物理成员的执行记录、待核验标记及只读复核。切换时同时核对旧 JSON 批次与 SQLite 中的未决命令。SDK 的 `Deploy` 返回 `deploy.Attempt`，用 `Deployer.Verify` 和原下发 ID 复核。升级前停用旧写入端，核对旧记录。详见 [SDK 迁移说明](docs/cli-json-v2.md)。
- 云变更按账号保护未决步骤，已证实未发送的回退保留原审批状态。未证实的观测不能作为当前配置使用。
- 编译规则复用内部配置，快照按管理地址查找成员。普通诊断省略设备原始行。

## v0.26.0（2026-12-26）

- 对接新版连接器的会话和身份校验，使用 netops v1 的计划、快照与执行回执。升级前用旧版本处理在途执行，保留原数据及读取工具，重新采集并审批新计划。
- 配置普通诊断只保留行号和原因。显式请求完整解析结果可能包含敏感的设备配置。
- 显式 --journal 和 EXPECT_RECORD_DIR 传原始私有根，CLI 自动追加 v1。Go 端使用 Inventory()、terminal.Recorder，并关闭 OpenExecutions 返回的句柄。

## v0.25.0（2026-12-25）

- 使用 `github.com/gatework/netops/set` 处理端口和网络地址。`AddressSet.Ranges`、`traffic.FormatRange` 与 `design.Naming.Address` 改用 `ipset.Range`。端口集合请用 `Equal` 比较。
- 申请和地址集合解析拒绝带接口作用域的地址（如 `fe80::1%en0`），避免丢失作用域后误匹配。保留输入的 IPv4 映射规则与既有对象命名。若计算产生的 IPv6 范围重新读取后会变为 IPv4 或无法还原，保存时返回错误。

## v0.24.0（2026-12-07）

- `search` 和 JSON v2 按原始流量列出已满足、可扩展现有规则、需新增规则或待复核，并给出相关设备、规则和 NAT 依据。混合输入包含无法解析的值时，整条申请报错，CSV 中的其他有效行仍可处理。
- 按实际转发路径查询同区转发。在线查询以同次配置读取观测到的 HA 角色为准。区域绑定与转发冲突、Panorama 生效策略缺层或身份条件缺证时，受影响的流量需复核。
- 计划回放核对放通范围与审批范围。显式拒绝例外须单独审批，对象目录与收敛共用引用检查，迁移脚本生成后会重新解析并列出切换差异。
- 配置模型升至 16。旧审批可用 `change --show` 查看，执行前须重新生成并审批。当前 PAN-OS 连接器使用人工审阅和下发流程。

## v0.22.0（2026-12-04）

- 修正操作目录中原生命令不接受的参数。文件交接、导出和机器态错误复用共享契约，保留防火墙操作的工件大小和数量边界。

## v0.21.0（2026-12-03）

- MCP 操作支持绑定环境、输入工件和控制器目标。策略核查、方案设计及复核分别声明权限，设备变更返回人工执行命令。

## v0.20.1（2026-12-03）

- 指定独立运行环境时，计划与执行索引使用该环境传入的 HOME。显式目录和 Getenv 的优先级保持一致。

## v0.20.0（2026-12-03）

- 批量采集将成功、失败和中断回执写入环境数据库。计划及执行记录可按 ID 查找所属模块。
- 发布策略查询与变更审阅的操作目录。默认查询使用已采集证据，显式采集保留在线读取。
- 云策略计划和执行回执可按 ID 审阅与复核。显式使用的日志目录保存在私有环境库中。

## v0.19.0（2026-12-03）

- 支持按环境批量采集防火墙快照、查看匹配请求以及导出已验证的策略变更。

## v0.18.1（2026-12-03）

- 单台防火墙健康报告中的复核命令保留管理地址、设备筛选和排除条件。使用环境采集结果时，复核从该环境离线读取；使用固定快照时，复核沿用原快照 ID。
- 用 `change --show 执行ID` 查看部分写入的设备回执时，可看到已确认的命令数和待核对的命令。PAN-OS 按候选批次显示提交状态。回执有原下发 ID 时给出带日志目录的 `change --verify` 命令，已确认的配置回读显示观测时间和指纹。

## v0.18.0（2026-12-03）

- 防火墙设备与阿里云策略表统一使用 `change --plan`、`--show REF`、`--apply PLAN_ID --confirm PLAN_ID` 和 `--verify ATTEMPT`。脚本继续按原动作的 JSON schema 读取结果。
- 云端每次执行及复核都有独立执行 ID。重复下发返回原始操作的回执，复核记录本次回读的配置和流量证据。v0.17 的历史云回执仍可按原摘要复核。

## v0.17.0（2026-12-02）

- 接入阿里云云防火墙。按账号、地域和边界核查互联网、VPC 和 NAT 访问控制策略，显示首次命中的策略 UUID。NAT 网关支持只读查询 SNAT 和 DNAT 映射。
- 云策略使用可编辑的 Firemon `.fw` 脚本。查询列出命中策略、变更位置与回退脚本。编辑后按原申请范围重新验证，正式执行须确认审批摘要。
- 云端写入后立即回读，更新本地观测与解析缓存。回退按官方回执中的 UUID 执行。工单分别记录控制面配置和数据面流量证据。
- 云观测支持导出、导入及固定快照查询。离线与固定输入核查只读使用解析缓存，混合路径按设备出口和受保护公网地址核对。

## v0.16.1（2026-12-02）

- 离线解析、指定设备配置及固定快照查询可读取已有解析缓存。在新目录、缓存缺项或内容损坏时，直接在内存中解析原文，保留配置指纹。
- 工单复核只读访问运行配置回执。

## v0.16.0（2026-12-02）

- `nat` 可按转换前源、目的及虚拟路由器复核映射，`--verbose` 显示原生规则、配置来源及未决的区域或首匹配条件。单台导出配置可直接交给 `search`、`nat`、`usage` 等命令的 `--device-config`。
- `search --flow-page N` 每页展示最多 64 个源目组合，保留整单的匹配、变更方案和退出码。
- `search --plan-out` 导出整单文件。`order verify FILE` 离线核对参与成员、访问首匹配、NAT 和前序依赖；缺少 StoneOS 保存或 PAN-OS 提交回执时返回 4。
- 沿用 v0.15.0 模型 13 的整单、成员方案与物理执行回执。模型 12 的工单和设备方案须从配置原文重新审阅。将 `verify --order FILE` 迁移为 `order verify FILE`，JSON 保留原审计字段，可用 `--journal DIR` 复用原执行目录。
- 帮助按运维任务分组，设备方案的审阅入口为 `change show FILE`。命中历史和变更记录随所选环境保存在 `tools/firemon/`，可用两个共享根目录变量运行迁移副本。

## v0.15.0（2026-12-02）

- 策略查询按 PAN-OS 地址族、用户身份及 HIP 条件复核首条策略。已知两端二层区域的透明设备可在无路由表时查询。解析模型升至 13，旧方案需重新生成。
- NAT 查询保留首条豁免的原生规则、顺序和范围。部分豁免的流量可与后续 PAT 并列核查。
- 变更后按物理成员发布实际回读的配置。整单复核采用更新的同成员观测；已放通的工单也能导出并核验。
- 收敛保留部分覆盖的相反动作，接受可核对来源的命中统计导出。跨厂商迁移核查首选和等价路由，以及两端地址条件的实际覆盖范围。
- 双厂商转发模式验收扩展至 28 笔工单，备份回放可按指定二进制核对摘要。

## v0.14.0（2026-12-02）

- NAT 反查支持虚拟路由器、透明区域绑定、双侧端口与原文复核。StoneOS 跨虚拟路由器复用 NAT 编号时按各自规则表定位插入。解析模型升级至 12，旧快照从原文恢复，旧方案须重新审阅。
- 逐跳访问报告保留无法确定的 NAT 实际影响的流量。大工单可用 `--flow-page` 分页逐对核查。
- 访问申请可随设备方案导出整单文件，通过 `verify --order` 根据成员回执及运行配置快照复核原申请和前序依赖。
- 从 NAT 反查转入访问复核时保留原配置来源和离线环境，在设备群中沿客户端的实际路由上下文核查上游策略。只在未绑定的非默认虚拟路由器找到网段时，提示补充区域归属。
- 静态 NAT 的回程以去程实际出口为入口，独立检查回程各路径的源转换。
- 整单复核在原申请下列出成员、区域、转换前后流量和决定策略。PAN-OS 的执行与历史回执区分已提交、拒绝和待核实。
- 增加 `make pilot` 本地验收，覆盖三层、透明及混合部署的放通、显式拒绝、默认拒绝和应用未知，以及方案预览和回退。

## v0.13.0（2026-12-02）

- 用 `cache import DIR` 导入备份、`--snapshot ID` 复核固定证据。设备清单选择与防火墙 HA 拓扑分别由 `--environment`、`--topology` 指定。单文件解析使用 `parse --device-config FILE`。
- `change show` 审阅导出的方案，`change plan --plan-file FILE` 校验目标并保存。`change apply DIGEST --confirm DIGEST` 返回独立执行 ID，供 `change verify` 复核。
- 查询的 JSON 使用统一结果文档。设备筛选一律使用 `--select`，收敛计划使用 `--finding` 选择检查结果。策略命中计数按物理成员及其观测时间归档。

## v0.12.0（2026-12-02）

- 访问工单按流量列出现状，再按防火墙展示命中的策略定义。修改方案包含修改前的字段、新增成员和修改后的定义，新策略标明插入位置。默认文本和 Markdown 工单直接列出评估设备、命中规则的厂商配置，以及已验证方案的变更和回退命令。
- 封堵报告列出拒绝策略或拟新增策略；地址引用标明策略顺序和禁用状态。NAT 查询显示区域、映射方向和遮蔽状态。收敛列出清理项，迁移报告列出需复核的策略和 NAT。
- 支持按保护区域网段定位路由、透明和混合防火墙。按物理成员核对命中计数与配置，区分查询时刻、计数采集时刻及观察窗口。
- `search`、`block`、`converge plan` 可用 `--plan-out` 导出已验证方案。`deploy --plan-file` 默认预演，执行前核对目标、配置基线和审阅命令。批量访问工单保留前置变更次序。
- 命令行有不兼容调整：设备登录名使用 `--ssh-user`，`search --user` 表示访问者。常规本地查询直接输出 JSON 结果，共享环境读取及显式离线读取保留来源回执。访问核查退出码 0 表示无需变更，3 表示需变更，4 表示需复核。

## v0.11.2（2026-12-02）

- 更新 NetOps v0.17.0 与 Net Connector v0.16.2，共用缓存读取、设备会话与多步配置校验。

## v0.11.1（2026-12-02）

- 更新 Net Connector v0.16.1，PAN-OS 多步读取失败后保留之前成功的原始配置。

## v0.11.0（2026-12-01）

- 策略和命中计数查询支持统一的环境、联机与离线读取。回执保留当前成功项、原始时间和失败原因，固定文件与命名快照可独立回放。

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
