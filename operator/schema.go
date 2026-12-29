package operator

import (
	"strings"

	op "github.com/gatework/netops/v2/operator"
)

// Describe the stable wire fields. The rule, receipt and vendor details are
// extensible. Use explicit alternatives for custom JSON encodings and CSV.
func outputSchema(t task) map[string]any {
	type shape = map[string]any
	scalar := func(kind string) shape { return shape{"type": kind} }
	object := func(required string, fields shape) shape {
		return shape{"type": "object", "required": strings.Fields(required), "properties": fields}
	}
	list := func(item shape) shape { return shape{"type": "array", "items": item} }
	text, flag := scalar("string"), scalar("boolean")
	mode := shape{"type": "string", "enum": []string{"strict", "inferred"}}
	invalid := object("notes", shape{"notes": shape{"type": []string{"array", "null"}}})
	pending := object("target_kind reason", shape{"target_kind": text, "reason": text})
	variants := func(cases ...shape) shape { return shape{"anyOf": cases} }
	var schema shape
	switch t.path {
	case "search":
		deviceFields := shape{
			"target_kind": shape{"const": "device"}, "evaluation_mode": mode, "request": scalar("object"),
			"verdict": text, "disposition": text, "needs_review": flag, "firewalls": list(scalar("object")),
			"premises": list(scalar("object")), "coverage_gaps": list(scalar("object")),
		}
		if t.action == "" {
			deviceFields["decision_details"] = list(object("cluster member path traffic first_match outcome", shape{
				"cluster": text, "member": text, "path": scalar("integer"), "traffic": text, "outcome": text,
				"first_match": object("outcome", shape{"rule_id": text, "rule_number": scalar("integer"), "outcome": text}),
				"premises":    list(scalar("object")), "possible": list(scalar("object")), "incomplete": flag, "path_conflict": flag,
			}))
			deviceFields["decision_details_truncated"] = flag
		}
		device := object("target_kind evaluation_mode request verdict disposition needs_review firewalls", deviceFields)
		cloud := object("target_kind evaluation_mode decision baseline", shape{
			"target_kind": shape{"const": "cloud"}, "evaluation_mode": mode, "decision": object("verdict", shape{"verdict": text}), "baseline": text,
		})
		hybrid := object("target_kind evaluation_mode physical verdict", shape{
			"target_kind": shape{"const": "hybrid"}, "evaluation_mode": mode, "physical": device, "cloud": cloud, "verdict": text,
		})
		review := object("target_kind evaluation_mode verdict disposition", shape{"target_kind": shape{"enum": []string{"cloud", "hybrid"}}, "evaluation_mode": mode, "verdict": text, "disposition": text})
		row := object("ticket", shape{"ticket": scalar("object"), "report": device, "error": text, "depends_on_lines": list(scalar("integer"))})
		row["oneOf"] = []shape{{"required": []string{"report"}}, {"required": []string{"error"}}}
		schema = op.WithResultSchema(variants(device, cloud, hybrid, review, list(row), invalid, pending))
	case "change", "order.verify":
		plan := object("digest baseline", shape{"digest": text, "evaluation_mode": mode, "verified": flag, "scope_digest": text})
		attempt := object("execution_id status", shape{"execution_id": text, "status": text})
		decision := object("status verified", shape{"status": text, "verified": flag, "evaluation_mode": mode})
		receipt := object("digest status control_plane data_plane", shape{"status": text, "digest": text, "control_plane": text, "data_plane": text})
		if t.path == "order.verify" {
			schema = op.WithResultSchema(variants(receipt, object("verified members tickets", shape{"verified": flag, "members": list(scalar("object")), "tickets": list(scalar("object"))})))
		} else {
			schema = op.WithResultSchema(variants(plan, attempt, decision, receipt, invalid, pending))
		}
	case "health":
		score := shape{"type": []string{"object", "null"}}
		device := object("device score", shape{"device": text, "score": score, "score_reason": text})
		schema = op.WithResultSchema(object("summary devices", shape{"summary": scalar("object"), "devices": list(device)}))
	case "migrate":
		if t.action == "template" {
			schema = op.ResultSchemaFor[struct {
				Mapping string `json:"mapping_file"`
			}]()
		} else {
			schema = op.WithResultSchema(scalar("object"))
		}
	case "collect":
		schema = op.WithResultSchema(variants(object("collected failed", shape{"collected": scalar("integer"), "failed": scalar("integer"), "snapshot_id": text}), object("target", shape{"target": scalar("object")}), pending))
	default:
		schema = op.WithResultSchema(shape{"type": []string{"object", "array"}})
	}
	return schema
}
