package operator

import (
	"context"

	domain "github.com/gatework/firemon/internal/cli"
	"github.com/gatework/netops/v2/patrol"
)

// ReadPatrol shares the offline source with the authorized suite overview.
func ReadPatrol(ctx context.Context, q patrol.Query) (patrol.Report, error) {
	return domain.ReadPatrol(ctx, q)
}

// PatrolTemplate describes optional access checks for config/firemon/patrol.yml.
const PatrolTemplate = `# 仅在固定物理防火墙快照上严格离线复核关键访问流。
# 地址采用单个 IPv4，服务采用 tcp/端口 或 udp/端口。预期为 allow 或 deny。
# 可选 vr、from_zone 和 to_zone 指定路由实例及区域。at 为两批共用的策略判定时间。
# targets:
#   - name: 核心业务访问
#     src: 192.0.2.10
#     dst: 198.51.100.20
#     service: tcp/443
#     expected: allow
#     severity: high
#     vr: trust-vr
#     from_zone: trust
#     to_zone: dmz
#     at: "2026-06-01T09:00:00Z"
`
