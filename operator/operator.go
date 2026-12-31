// Package operator exposes the firemon operator tasks to linked clients.
package operator

import (
	"cmp"
	"context"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	domain "github.com/gatework/firemon/internal/cli"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/term"
)

// Operations exposes Firemon using the caller-selected suite environment.
func Operations() []op.Operation { return catalog(scope{}) }

// OperationsForEnvironment binds the HTTP catalog to one environment and its
// shared artifact directory. An empty environment selects standalone default.
func OperationsForEnvironment(environment, artifactRoot string) []op.Operation {
	items := catalog(scope{environment: environment, artifacts: artifactRoot, bound: true})
	return op.BindManagedChange(items, "firemon", environment, func(ctx context.Context, argv []string, out, diagnostics io.Writer) int {
		return domain.RunOperatorEnvironment(ctx, environment, argv, out, diagnostics)
	})
}

type task struct {
	path, action, effect, flags, files, required, description string
	permission, scope                                         string
	fixed                                                     []string
}

func tasks() []task {
	const deviceScope = "vendor snapshot timezone "
	const selectors = deviceScope + "cloud-target "
	const sources = "device-config predefined-service cloud-snapshot topology"
	const query = "src dst service application from-zone to-zone virtual-router strict at user url-category flow-page require-explicit "
	const design = "description egress name nat nat-ip nat-port no-log schedule "
	return []task{
		{path: "search", effect: "read", permission: "read", scope: "environment", flags: selectors + query + "explain", files: sources + " file device-dns-file", fixed: []string{"--no-design"}, description: "离线核查访问、规则和路径。提供源、目的、服务，或 CSV 工单 file。单条物理设备查询可用 explain 展示前提与首命中。"},
		{path: "search", action: "plan", effect: "plan", permission: "plan", scope: "environment", flags: selectors + query + design + "until", files: sources + " file device-dns-file", fixed: []string{"--offline"}, description: "设计单条访问或批量 CSV 工单，可导出已验证的变更及整单文件。"},
		{path: "search", action: "live", effect: "collect", permission: "collect", scope: "environment", flags: "src dst service application from-zone to-zone virtual-router strict user url-category cloud-target require-explicit resolve device-dns", fixed: []string{"--live", "--no-design"}, required: "src dst service", description: "在所选环境中在线核查访问，支持实时解析域名。"},
		{path: "objects", effect: "read", permission: "sensitive_read", scope: "environment", flags: deviceScope + "kind name address service vsys offset limit", files: "device-config predefined-service topology", fixed: []string{"--offline"}},
		{path: "parse", effect: "read", permission: "sensitive_read", scope: "environment", flags: selectors + "dump", files: sources},
		{path: "zones.suggest", effect: "read", permission: "read", scope: "environment", flags: deviceScope, files: sources},
		{path: "converge", effect: "read", permission: "read", scope: "environment", flags: selectors + "cluster min-window", files: sources + " hits hits-dir"},
		{path: "converge.plan", effect: "plan", permission: "plan", scope: "environment", flags: deviceScope + "finding cluster min-window", files: sources + " hits hits-dir", fixed: []string{"--offline"}},
		{path: "hits.collect", effect: "collect", permission: "collect", scope: "environment", flags: "vendor timezone cloud-target ", files: "predefined-service"},
		{path: "hits.collect", action: "cached", effect: "read", permission: "read", scope: "environment", flags: "vendor timezone cloud-target ", files: "predefined-service cloud-snapshot", description: "查看所选环境已归档的策略计数。"},
		{path: "cache.status", effect: "read", permission: "read", scope: "environment", flags: "vendor"},
		{path: "cache.import", effect: "collect", permission: "collect", scope: "environment", flags: "cloud-target vendor", files: "file topology", required: "file"},
		{path: "cache.import", action: "preview", effect: "read", permission: "sensitive_read", scope: "environment", flags: "cloud-target vendor", files: "file topology", required: "file", fixed: []string{"--dry-run"}, description: "预览所选清单的备份或云观测导入结果。"},
		{path: "nat", effect: "read", permission: "read", scope: "environment", flags: selectors + "ip src dst service virtual-router", files: sources},
		{path: "usage", effect: "read", permission: "read", scope: "environment", flags: deviceScope + "addr include-any", files: sources},
		{path: "audit", effect: "read", permission: "read", scope: "environment", flags: selectors, files: sources},
		{path: "health", effect: "read", permission: "read", scope: "environment", flags: deviceScope + "cluster", files: sources},
		{path: "hits.show", effect: "read", permission: "read", scope: "environment", flags: "name", files: "hits-dir", required: "name"},
		{path: "hits.import", effect: "collect", permission: "collect", scope: "environment", flags: deviceScope + "name", files: "file predefined-service", required: "file name"},
		{path: "predefined-service", effect: "read", permission: "read", scope: "environment", flags: deviceScope, files: sources},
		{path: "collect", effect: "collect", permission: "collect", scope: "environment", flags: "parallel cloud-target vendor timezone device-dns", files: "predefined-service"},
		{path: "block", effect: "plan", permission: "plan", scope: "environment", flags: selectors + "src dst service description name no-log", files: sources, fixed: []string{"--offline"}},
		{path: "migrate", effect: "plan", permission: "plan", scope: "environment", flags: deviceScope + "to", files: sources + " mapping", required: "to", fixed: []string{"--offline"}},
		{path: "migrate", action: "template", effect: "plan", permission: "plan+save", scope: "environment", flags: deviceScope + "to", files: sources, required: "to", fixed: []string{"--offline"}, description: "从源配置生成目标厂商迁移映射模板。"},
		{path: "order.verify", effect: "read", permission: "sensitive_read", scope: "environment", flags: "timezone snapshot", files: "file predefined-service", required: "file"},
		{path: "change", action: "plan", effect: "plan", permission: "plan", scope: "environment", flags: selectors + "src dst service application from-zone to-zone virtual-router require-explicit strict " + design, files: "plan-file cloud-snapshot predefined-service", fixed: []string{"--offline"}},
		{path: "change", action: "show", effect: "read", permission: "sensitive_read", scope: "environment"},
		{path: "change", action: "show_file", effect: "read", permission: "sensitive_read", scope: "environment", files: "file", required: "file", description: "离线审阅已导出的单设备审批文件或云方案。"},
		{path: "change", action: "apply", effect: "operator_cli", permission: "operator_cli", scope: "environment", description: "由运维人员核对计划摘要并执行已审批的设备或云变更。"},
		{path: "change", action: "verify", effect: "verify", permission: "verify", scope: "receipt", description: "用原执行回执回读复核所选环境的设备或云目标。"},
		{path: "change", action: "cloud_review", effect: "plan", permission: "plan", scope: "environment", files: "plan-file reviewed-script", required: "plan-file reviewed-script", fixed: []string{"--plan", "--offline"}, description: "按原云方案约束离线复核已编辑脚本并生成新摘要。"},
		{path: "change", action: "cloud_rollback", effect: "plan", permission: "plan", scope: "environment", flags: "rollback-of", required: "rollback-of", fixed: []string{"--plan", "--offline"}, description: "依据已执行的云方案摘要编制回退方案。"},
		{path: "settings.show", effect: "read", permission: "sensitive_read", scope: "environment"},
		{path: "settings.validate", effect: "read", permission: "sensitive_read", scope: "environment", files: "file"},
		{path: "settings.import", effect: "operator_cli", permission: "operator_cli", scope: "environment", description: "通过 CLI 安装或替换用户默认设置。"},
		{path: "settings.import", action: "preview", effect: "read", permission: "sensitive_read", scope: "environment", files: "file", required: "file", fixed: []string{"--dry-run"}, description: "预览将工件中的设置安装为默认设置。"},
		{path: "snapshot.list", effect: "read", permission: "read", scope: "environment", flags: "cloud-target vendor", files: "topology"},
		{path: "snapshot.show", effect: "read", permission: "sensitive_read", scope: "environment", flags: "cloud-target vendor", files: "topology"},
	}
}

type scope struct {
	environment, artifacts string
	bound                  bool
}

type invocationKey struct{}

func catalog(s scope) []op.Operation {
	root := domain.OperatorCommands()
	var routes []op.Route
	var grants []op.AccessGroup
	definitions := map[string]task{}
	for _, t := range tasks() {
		route := op.Route{Path: t.path, Action: t.action, Effect: t.effect, Flags: t.flags, Fixed: t.fixed}
		if t.path == "snapshot.show" {
			route.Operands = "target"
		}
		if t.action == "cloud_rollback" {
			route.Required = "rollback-of"
		}
		if t.action == "live" {
			route.Required = t.required
		}
		if t.path == "migrate" {
			route.Required = "to"
		}
		routes = append(routes, route)
		id := "firemon." + t.path
		if t.action != "" {
			id += "." + t.action
		}
		definitions[id] = t
		grants = append(grants, op.AccessGroup{Effect: t.effect, Permission: t.permission, Scope: t.scope, Names: strings.TrimPrefix(id, "firemon.")})
	}
	ops := op.Catalog(root, func(ctx context.Context, args []string, out, errOut io.Writer) int {
		call, ok := ctx.Value(invocationKey{}).(*invocation)
		if !ok {
			return domain.ExitUsage
		}
		return call.run(ctx, args, out, errOut)
	}, routes)
	for i := range ops {
		if ops[i].ID == "firemon.patrol" || ops[i].ID == "firemon.review" {
			continue
		}
		t, ok := definitions[ops[i].ID]
		if ok {
			cmd, _, _ := root.Find(strings.Split(t.path, "."))
			configure(&ops[i], t, cmd, s)
		}
		if t.effect == "operator_cli" {
			ops[i] = ops[i].WithResultVersions(1)
			continue
		}
		ops[i].OutputSchema = outputSchema(t)
		ops[i] = ops[i].WithResultVersions(domain.ResultVersion(t.path))
		id := ops[i].ID
		schema := domain.ResultSchema(t.path)
		invoke := ops[i].Invoke
		ops[i].Invoke = func(ctx context.Context, args map[string]any) (map[string]any, error) {
			doc, err := invoke(ctx, args)
			if doc != nil && doc["schema"] == nil {
				// Locally rejected inputs never reached the CLI. Use the
				// same domain version as successful invocations.
				doc["schema"] = schema
			}
			return term.OperationDocument(id, term.RequestID(ctx), doc), err
		}
	}
	if s.bound {
		ops = patrol.BindWithReview(ops, "firemon", ReadPatrol, cmp.Or(s.environment, "default"))
		grants = append(grants, op.AccessGroup{Effect: "read", Permission: "read", Scope: "environment", Names: "patrol review"})
		return op.DeclareAccess(ops, grants)
	}
	return patrol.BindWithReview(ops, "firemon", ReadPatrol)
}

func configure(item *op.Operation, t task, cmd *cobra.Command, s scope) {
	if t.description != "" {
		item.Description = t.description
	}
	fields, _ := item.InputSchema["properties"].(map[string]any)
	if t.effect == "operator_cli" {
		handoff(item, t, fields, s)
		return
	}
	if s.bound {
		delete(fields, "environment")
	}
	// Actions backed by artifacts have a different native spelling. Use
	// the same fixed switches and file mapping as the invocation renderer.
	switch item.ID {
	case "firemon.change.show_file":
		item.Route = []string{"firemon", "change", "--" + fileFlag(t, "file"), "FILE"}
	case "firemon.change.cloud_review":
		item.Route = append([]string{"firemon", "change"}, t.fixed...)
		item.Route = append(item.Route, "--plan-file", "PLAN_FILE", "--"+fileFlag(t, "reviewed-script"), "REVIEWED_SCRIPT")
	case "firemon.change.cloud_rollback":
		item.Route = append([]string{"firemon", "change"}, t.fixed...)
		item.Route = append(item.Route, "--rollback-of", "PLAN_DIGEST")
	}
	fileFlags := declare(item, t, cmd, fields)
	invoke := item.Invoke
	item.Invoke = func(ctx context.Context, in map[string]any) (map[string]any, error) {
		args := maps.Clone(in)
		if args == nil {
			args = map[string]any{}
		}
		for k := range strings.FieldsSeq(t.required) {
			if args[k] == nil {
				return invalid(), nil
			}
		}
		for k := range args {
			if _, ok := fields[k]; !ok {
				return invalid(), nil
			}
		}
		call, err := s.invocation(ctx, t, args, fileFlags)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return invalid(), nil
		}
		defer call.close()
		doc, err := invoke(context.WithValue(ctx, invocationKey{}, call), args)
		if err != nil {
			return nil, err
		}
		return call.finish(ctx, doc)
	}
}

func handoff(item *op.Operation, t task, fields map[string]any, s scope) {
	switch t.path {
	case "change":
		fields["reference"] = map[string]any{"type": "string", "pattern": "^[a-f0-9]{64}$", "x-gatework-cli-placeholder": "PLAN_DIGEST", "description": "已审阅的完整方案摘要"}
		item.Route = []string{"firemon", "change", "--apply", "PLAN_DIGEST", "--confirm", "CONFIRM_DIGEST"}
		item.Usage = "firemon change --apply PLAN_DIGEST --confirm CONFIRM_DIGEST [--confirm-scope CONFIRM_SCOPE_DIGEST]。请人工审阅并填写完整摘要，分段方案另行确认范围摘要。"
	case "settings.import":
		item.Route = []string{"firemon", "settings", "import", "FILE"}
		item.Usage = "firemon settings import FILE [--replace]"
	}
	if s.bound {
		delete(fields, "environment")
		if s.environment != "" {
			item.Route = append(item.Route, "--environment", s.environment)
			item.Usage = strings.Replace(item.Usage, strings.Join(item.Route[:len(item.Route)-2], " "), strings.Join(item.Route, " "), 1)
		}
	}
	opCopy := *item
	item.Invoke = func(ctx context.Context, args map[string]any) (map[string]any, error) {
		return op.HandoffWithArguments(opCopy, args), ctx.Err()
	}
}
func declare(item *op.Operation, t task, cmd *cobra.Command, fields map[string]any) map[string]string {
	fileFlags := make(map[string]string)
	for field := range strings.FieldsSeq(t.files) {
		flag := fileFlag(t, field)
		if cmd.Flag(flag) == nil && flag != "" && flag != "show" && flag != "script" {
			continue
		}
		fields[field] = map[string]any{"type": "string", "minLength": 1, "description": "当前环境 artifacts 目录下的相对路径：" + field}
		fileFlags[field] = flag
	}
	if _, ok := fileFlags["device-config"]; ok {
		fields["management-ip"] = map[string]any{"type": "string", "description": "本地配置所属设备的管理 IP，用于标识离线导出的方案；需同时指定 device-config。"}
	}
	if t.required != "" {
		required, _ := item.InputSchema["required"].([]string)
		for field := range strings.FieldsSeq(t.required) {
			if !slices.Contains(required, field) {
				required = append(required, field)
			}
		}
		item.InputSchema["required"] = required
	}
	if fields["strict"] != nil {
		fields["strict"] = map[string]any{"type": "boolean", "description": "严格判定保留不确定性。MCP 默认为 true。仅显式指定 false 时允许基于已记录前提推断。"}
	}
	if t.path == "search" && t.action != "live" {
		item.InputSchema["oneOf"] = []any{map[string]any{"required": []string{"src", "dst", "service"}}, map[string]any{"required": []string{"file"}}}
	}
	if fields["explain"] != nil {
		var incompatible []any
		for _, field := range []string{"file", "cloud-target", "cloud-snapshot"} {
			incompatible = append(incompatible, map[string]any{"required": []string{field}})
		}
		item.InputSchema["not"] = map[string]any{
			"required": []string{"explain"}, "properties": map[string]any{"explain": map[string]any{"const": true}},
			"anyOf": incompatible,
		}
	}
	if t.path == "change" && t.action == "plan" {
		item.InputSchema["oneOf"] = []any{map[string]any{"required": []string{"src", "dst", "service"}}, map[string]any{"required": []string{"plan-file"}}}
	}
	if f := cmd.Flag("verbose"); f != nil && t.action != "cloud_review" && t.action != "cloud_rollback" {
		value := map[string]any{"type": "integer", "minimum": 0, "maximum": 2}
		if f.Value.Type() == "bool" {
			value = map[string]any{"type": "boolean"}
		}
		fields["verbose"] = value
	}
	if t.exportable() && t.action != "template" {
		fields["export"] = map[string]any{"type": "boolean", "description": "生成新工件包，并返回其中的相对文件名"}
	}
	if t.path == "converge.plan" {
		fields["export"] = map[string]any{"oneOf": []any{map[string]any{"type": "boolean"}, map[string]any{"type": "string", "enum": []string{"scripts", "plans"}}}, "description": "true 导出脚本和审批包；scripts 仅脚本，plans 仅审批包。"}
	}
	if t.path == "change" && t.action == "cloud_rollback" {
		fields["rollback-of"] = map[string]any{"type": "string", "pattern": "^[a-f0-9]{64}$"}
	}
	return fileFlags
}

func fileFlag(t task, field string) string {
	if field == "reviewed-script" {
		return "script"
	}
	if field != "file" {
		return field
	}
	switch t.path {
	case "change":
		return "show"
	case "order.verify", "cache.import", "settings.import", "settings.validate":
		return ""
	default:
		return "file"
	}
}

func (t task) exportable() bool {
	return t.path == "collect" || t.path == "block" || t.path == "converge.plan" || t.path == "migrate" || t.path == "search" && t.action == "plan"
}

func invalid() map[string]any {
	return map[string]any{"status": "invalid", "result": nil, "evidence": []any{}, "issues": []any{map[string]string{"code": "invalid_arguments"}}, "next_actions": []any{}}
}
