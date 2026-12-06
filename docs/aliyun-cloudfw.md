# 阿里云云防火墙运维

Firemon 将一个阿里云策略表作为一台虚拟防火墙。表的身份包含账号、地域、边界、云资源、方向和 IP 版本。互联网入站与出站分别登记，VPC 边界填写 ACL 策略组 ID，NAT 边界填写 NAT 网关 ID。可以把 `cloud_targets` 与物理防火墙的 `firewalls` 放在同一个拓扑文件中。[拓扑样例](../testdata/cloudfw/topology.yaml)

## 核对命中、拟议变更和回退

下面的样例可以在仓库根目录离线运行。Office 地址簿中的客户端访问已开启防护的公网地址时，第一条策略拒绝 HTTPS。命令显示处置结论、命中策略原文、拟插入的位置和已验证的变更及回退脚本，返回 3。每条命中策略旁列出首次由该策略判定的请求源、目的及服务。终端为脚本统一增加缩进，Markdown 在代码块中保留脚本原样。加 `-v` 查看引用对象，加 `-vv` 可核对观测时间、配置指纹和官方 API 返回的策略字段。

```sh
bin/firemon search --cloud-snapshot testdata/cloudfw/internet-in.json \
  --src 192.0.2.45 --dst 203.0.113.80 --service 443 --plan-out ./plans
```

用 `--no-design` 逐对核对原始源、目的和服务的当前策略结果。超过 64 对按范围汇总，可用 `--flow-page 1` 查看第一页。用 `--at 2026-11-30T10:00:00+08:00` 指定核查时刻时仅查询策略，云端时间条件缺少可判定证据时保留待核实。历史配置按指定的观测文件或快照选择。

`.fw` 是 Firemon 解释的云策略脚本。观察到的策略以云端 UUID 标识，新建策略以本次变更中的名称引用。运维人员可以在下发前读懂插入位置。下发时 Firemon 从新增操作的官方回执中取得 UUID，回退时按这份回执定位策略。脚本中的 `target` 固定策略表。CLI 通过官方 Go SDK 调用 OpenAPI。[Cloud Firewall SDK v12](https://pkg.go.dev/github.com/alibabacloud-go/cloudfw-20171207/v12/client)

样例生成的变更主体如下。原拒绝策略保留，优先放通的范围限定为一台客户端访问一个目的地址的 TCP 443。

```text
create policy as rule1 before uuid "lab-deny-office"
  description "Firemon ACL"
  source cidr 192.0.2.45/32
  destination cidr 203.0.113.80/32
  service tcp 443
  applications any
  action accept
  enabled yes
  schedule permanent
end
```

无显式命中时，已核实防护范围的边界按默认动作放通。工单要求必须有单独规则时加 `--require-explicit`。Monitor 策略表示放行并记录。域名、应用、时间条件或覆盖范围缺少可判定证据时，查询提示人工核实。云策略按 API 顺序首次命中。严格与宽松模式影响云端如何处理识别失败的应用流量。[访问控制策略](https://www.alibabacloud.com/help/en/cloud-firewall/cloudfirewall/overview-of-access-control-policies) · [访问控制引擎模式](https://www.alibabacloud.com/help/en/cloud-firewall/cloudfirewall/configure-the-strict-mode-of-the-internet-firewall)

## 审阅、执行和复核

`search --plan-out` 将本次需变更的策略表导出为 `.cloudplan`、`.fw` 和 `.rollback.fw`。前者保存原始申请与基线，后两者供人审阅。编辑正向脚本后，使用原审批文件重新校验。地址、端口或其他范围超出原申请时，重放失败。审核通过的语义改动会获得新的审批摘要。

```sh
firemon change --show ./plans/原摘要.cloudplan
firemon change --plan --plan-file ./plans/原摘要.cloudplan --script reviewed.fw --offline
firemon change --apply 新摘要 --confirm 新摘要
firemon change --show 执行ID
firemon change --verify 执行ID
firemon change --plan --rollback-of 新摘要
firemon change --apply 回退摘要 --confirm 回退摘要
```

下发和复核各自返回独立的 32 位执行 ID。用下发返回的 ID 发起复核，用任一次执行 ID 查看该次回执。v0.17 存量云下发回执缺少执行 ID，仍可用当时的 64 位方案摘要复核。

正式执行前检查 STS 账号、策略表、保护状态及配置基线。每次写入后重新采集云配置，供后续查询使用。控制面回读确认配置已存在。数据面确认还需要可绑定到本次请求、UUID、动作及执行后时间窗的实际流量日志。目前可由日志确认的申请须限定到单一源 IP、目的 IP、协议端口及一条决定策略。网段或多端口申请保留数据面待核实。可以用 `order --verify FILE.cloudplan` 离线检查已保存的证据，待核实时返回 4。部分成功时按已确认的步骤编制回退，缺少新增 UUID 的响应需要人工核对云端执行记录。

## 观测、查询与审计

在线使用 `--topology FILE --cloud-target ID` 选择策略表，SDK 使用官方凭据链。一次身份核验覆盖同一账户下的 Cloud Firewall 与 VPC 资源。日常查询读取最近的完整观测。用 `collect` 或显式 `--live` 刷新 API 资料，用 `--snapshot ID` 固定到某次观测。显式 `--journal DIR` 指定该次采集或变更的日志目录。新版本创建的计划及执行回执会在环境库登记所属模块，可在同一环境中按摘要或执行 ID 查看。观测 ID 区分采集时刻与计数，策略配置指纹只随配置和防护证据变化。

```sh
firemon collect --topology fleet.yaml --cloud-target prod-in --snapshot-out prod-in.json
firemon cache --import prod-in.json --topology fleet.yaml --cloud-target prod-in
firemon snapshot --list --topology fleet.yaml --cloud-target prod-in
firemon audit --cloud-snapshot prod-in.json -v
firemon hits --collect --cloud-snapshot prod-in.json -v
firemon nat --cloud-snapshot testdata/cloudfw/nat.json --ip 10.0.0.80 --service tcp/8443
```

NAT 边界 ACL 属于云防火墙。公网与内部地址、端口之间的实际转换来自区域 VPC NAT 网关的 SNAT 表和 DNAT 表，Firemon 对这两张映射表提供只读查询。混合路径可同时指定 `--device-config` 与 `--cloud-snapshot`，把已定位的物理出口流量交给受保护的互联网入站边界。`--no-design` 按原始申请显示两段防火墙的综合判定。证据足以关联上游放通和地址转换时，云端命中流量显示转换前的原始请求。上游策略或转换结果待核实时，报告标明云端策略匹配范围和待核对原因。共享地址转换涉及的云端放通范围需要独立审阅。混合路径暂不导出审批包。
