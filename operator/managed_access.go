package operator

import native "github.com/gatework/netops/operator"

// managedAccess records the reviewed side effects and supported resource bounds.
func managedAccess(ops []native.Operation) []native.Operation {
	return native.DeclareAccess(ops, []native.AccessGroup{
		{Effect: "collect", Permission: "collect", Scope: "environment", Names: "cache.import collect hits.collect hits.import search.live"},
		{Effect: "operator_cli", Permission: "operator_cli", Scope: "environment", Names: "change.apply settings.import"},
		{Effect: "plan", Permission: "plan+save", Scope: "environment", Names: "migrate.template"},
		{Effect: "plan", Permission: "plan", Scope: "environment", Names: "block change.plan change.cloud_review change.cloud_rollback converge.plan migrate search.plan"},
		{Effect: "read", Permission: "read", Scope: "environment", Names: "audit cache.status converge health hits.collect.cached hits.show nat predefined-service search snapshot.list usage zones.suggest"},
		{Effect: "read", Permission: "sensitive_read", Scope: "environment", Names: "cache.import.preview change.show change.show_file objects order.verify parse settings.import.preview settings.show settings.validate snapshot.show"},
		{Effect: "verify", Permission: "verify", Scope: "receipt", Names: "change.verify"},
	})
}
