// Package operator exposes the firemon operator tasks to linked clients.
package operator

import (
	"context"
	"strings"

	domain "github.com/gatework/firemon/internal/cli"
	op "github.com/gatework/netops/operator"
)

// Operations returns the executable tasks and human-operated routes.
func Operations() []op.Operation {
	ops := op.Catalog(domain.OperatorCommands(), domain.RunOperation, []op.Route{
		{Path: "zones.suggest", Effect: "read", Flags: "src dst snapshot"},
		{Path: "converge", Effect: "read", Flags: "snapshot cloud-target"},
		{Path: "converge.plan", Effect: "plan", Flags: "finding snapshot"},
		{Path: "hits.collect", Effect: "collect", Flags: "cloud-target"},
		{Path: "cache.status", Effect: "read"},
		{Path: "search", Effect: "read", Flags: "src dst service snapshot cloud-target require-explicit", Required: "src dst service", Fixed: []string{"--no-design"}},
		{Path: "nat", Effect: "read", Flags: "ip service virtual-router snapshot cloud-target"},
		{Path: "usage", Effect: "read", Flags: "addr include-any snapshot"},
		{Path: "audit", Effect: "read", Flags: "snapshot cloud-target"},
		{Path: "health", Effect: "read", Flags: "fail-on snapshot"},
		{Path: "hits.show", Effect: "read", Flags: "name"},
		{Path: "predefined-service", Effect: "read"},
		{Path: "collect", Effect: "collect", Flags: "parallel cloud-target"},
		{Path: "change", Effect: "plan", Action: "plan", Flags: "src dst service snapshot cloud-target require-explicit", Required: "src dst service"},
		{Path: "settings.show", Effect: "read"},
		{Path: "settings.validate", Effect: "read"},
		{Path: "snapshot.list", Effect: "read"},
		{Path: "snapshot.show", Effect: "read", Operands: "target"},
		{Path: "change", Effect: "read", Action: "show"},
		{Path: "change", Effect: "operator_cli", Action: "apply"},
		{Path: "change", Effect: "verify", Action: "verify"},
	})
	for _, route := range []struct{ id, desc, options string }{
		{"cloud_review", "人工重放已审批云方案的编辑脚本，校验申请范围并生成新摘要。", "--plan --plan-file APPROVED.cloudplan --script REVISED.fw --offline"},
		{"cloud_rollback", "根据已执行的云变更摘要生成回退方案。", "--plan --rollback-of PLAN_DIGEST --offline"},
	} {
		path := append([]string{"firemon", "change"}, strings.Fields(route.options)...)
		item := op.Operation{ID: "firemon.change." + route.id, Description: route.desc, Usage: strings.Join(path, " "), Effect: "operator_cli", Route: path, InputSchema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false}, OutputSchema: op.ResultSchema()}
		item.Invoke = func(ctx context.Context, _ map[string]any) (map[string]any, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return op.Handoff(item), nil
		}
		ops = append(ops, item)
	}
	return ops
}
