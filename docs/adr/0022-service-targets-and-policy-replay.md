# 0022　服务目标、首条命中与变更复验

2026-12-26 采用。补充 [0017](0017-determinate-verdicts-with-premises.md) 和 [0018](0018-hop-chaining-and-change-risk.md)。

混合目标的独立分段交付和范围确认由 [ADR 0023](0023-verified-scopes.md) 更新。

## 业务问题

网络值班人员输入一个源、一个目的和一个协议端口，首先要知道当前能否访问，哪条规则决定结果。审核人需要核对实际命中的对象成员、哪些客户端还需要变更、变更会不会连带开放另一条路径。执行人要能确认只写了获批的设备和规则。三个环节使用同一份申请，按设备实际收到的报文工作。

## 服务语义

每个 `firemon.ServiceTarget` 包含一个协议端口集合和可选应用。目标之间取并集，单个目标里的端口和应用取交集。一个申请内所有目标共用观察时刻、库存和累计计算预算。用户输入、设备默认端口和路径上经过转换的端口分别保留。

| 输入 | 需要单独回答的目标 |
| --- | --- |
| `--service 443` | TCP/443，未指定应用 |
| `--service udp/53,54` | UDP/53–54 |
| `--service icmp,443` | ICMP 与 TCP/443。只有 TCP、UDP、SCTP 可被裸端口继承 |
| `--service 443,app:ssh` | TCP/443 及按设备默认端口判断的 SSH |
| `--service 443 --application ssh` | 运行在 TCP/443 的 SSH |
| `--service app:ssh --application ssl` | 语义冲突，整行输入失败 |

设备端口推断保留前提。未知应用、循环组、无法枚举的成员和冲突的转发分支不能提供确定放通的依据。静态应用组查询逐成员求值，申请写入时需明确具体应用。应用默认端口由当前设备定义，不能把默认端口等同于任意端口。[PAN-OS 应用组](https://docs.paloaltonetworks.com/network-security/security-policy/administration/objects/application-groups/create-an-application-group-pm) 和 [application-default](https://docs.paloaltonetworks.com/ngfw/administration/app-id/application-default) 分别说明了组和端口的作用。

## 查询与归因

1. 先按受保护网络、路由和接口确定到达位置。每条路径保留入站 `original`、安全策略实际检查的 `policy`、转发 `translated`。策略路由的丢弃终止该分支，跳过策略路由的动作改查普通路由表。参考 [PAN-OS PBF 动作](https://docs.paloaltonetworks.com/ngfw/help/12-1/policies/policies-policy-based-forwarding/policy-based-forwarding-forwarding-tab)。
2. StoneOS 的双向静态映射优先于普通转换。命中后跳过普通 SNAT、DNAT。区分设备安全策略看到的目的端口和用户申请的端口。参考 [StoneOS 报文处理顺序](https://kb.hillstonenet.com/en/wp-content/uploads/2023/01/StoneOS_WebUI_User_Guide_X_5.5R10-1.pdf#page=163)。
3. 依照设备顺序，先命中的规则从剩余流量中扣除。分别记录确定命中、依赖前提的命中和可能先命中的规则。只有属于该规则的实际决策集合才用于标记对象成员。禁止把各维度独立命中的值再拼成未经验证的客户端组合。
4. 把每跳决定的流量经过策略变换和上游 NAT 链反向投影到原始客户端。只有未被任何必经跳阻断的子集才可计为通过。两台设备对同一报文先放通后拒绝时，端到端为拒绝。两个客户端只有一个能通过时，端到端为部分放通。互斥分支对同一报文结论相反时，冲突部分待确认。
5. 客户端的 DNS 应答用于确定访问地址和转发路径。PAN-OS 的 FQDN 对象依据所属成员的设备缓存判断。相同名称无法证明两侧返回同一地址。有效期为 `[observed_at, expires_at)`，冲突或过期记录不能作为许可依据。普通 IP 查询没有设备 DNS 记录时保留 ADR 0017 的可见前提，严格模式保留可能命中。参考 [PAN-OS 地址对象刷新机制](https://docs.paloaltonetworks.com/network-security/security-policy/administration/objects/addresses/address-objects-fields)。

## 设计与执行

端口推断只用于现状核查。设计时对完整申请做严格验证，这一点取代 ADR 0017 中关于方案复用查询前提的表述。例如，已有一条只允许 SSL 的策略，TCP/443 的现状判断可以在 SSL 前提下放通。只填 443 的申请允许该端口上的任意应用，仍可能产生补充策略。只申请 SSL 时用 `--service 443 --application ssl`。工单必须保留两者的区别，复核时不能把推断结果写回审批条件。

设计以每个目标已核实的设备本地流量为输入，在同一成员上依次复用对象、分配名称和生成规则。最后从原配置重放合并结果，包含已经满足的目标。任一目标无法核实或合并复验不完整时，混合服务申请不导出可执行方案。显式 NAT 发布申请授权其列明的入口和后端。普通单侧申请不会自动授权另一个入口。封堵与放通都要检查实际路径及同一后端的其他入口。

变更前校验成员、配置、HA 角色及审批内容。PAN-OS 候选批次先检查命令能力和锁归属，核对干净的候选配置后才能提交。部分发送、提交状态不明或保存证据不足时，只读复验原执行。已确认持久化但本地发布失败时，恢复发布不能重复发送配置。[PAN-OS 配置锁与提交锁](https://docs.paloaltonetworks.com/ngfw/help/11-2/web-interface-basics/lock-configurations) 描述两类不同保护。

变更方案、控制面回读和真实会话各自有独立依据。按原访问申请做复核的流程可对照 [Tufin SecureChange 工作流](https://forum.tufin.com/support/kc/latest/Content/Suite/Workflows.htm)。本模块的离线结果只覆盖可建模的配置及所列前提。线上数据面仍需会话或流量日志核对。
