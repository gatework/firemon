package operator_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/gatework/firemon/internal/cli"
	"github.com/gatework/firemon/operator"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/inventory"
	netop "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/netops/v2/term"
)

func TestSnapshotsInSharedEnvironment(t *testing.T) {
	home, artifacts := t.TempDir(), t.TempDir()
	conf, data := filepath.Join(home, "conf"), filepath.Join(home, "data")
	t.Setenv("HOME", home)
	t.Setenv("GATEWORK_CONFIG_HOME", conf)
	t.Setenv("GATEWORK_DATA_HOME", data)
	t.Setenv("GATEWORK_ENVIRONMENT", "lab")
	t.Setenv("FIREMON_CONFIG", "")
	profiles := filepath.Join(conf, "environments")
	if err := os.MkdirAll(profiles, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(path string, body []byte) {
		t.Helper()
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	fw := device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "hillstone"}
	nxos := device.Device{ID: "leaf", Mgmt: netip.MustParseAddr("192.0.2.2"), Platform: "cisco_nxos"}
	devices, err := yaml.Marshal(inventory.File{Devices: []device.Device{fw, nxos}})
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(profiles, "lab.yml"), []byte("inventory: devices.yml\n"))
	write(filepath.Join(profiles, "devices.yml"), devices)
	importSet := func(members ...device.Device) string {
		t.Helper()
		dir := t.TempDir()
		for _, member := range members {
			raw := []byte("hostname leaf\n")
			if member.ID == fw.ID {
				raw = read("../vendors/hillstone/testdata/basic.conf")
			}
			write(filepath.Join(dir, member.ID+"-"+member.Mgmt.String()+".txt"), raw)
		}
		inv, report := device.New(members)
		if report.Accepted != len(members) {
			t.Fatal(report.Rejected)
		}
		_, set, err := snapshot.ImportSet(t.Context(), filepath.Join(bootstrap.VersionedDir(data), "environments", "lab", "cache"), "lab", inv, dir, false)
		if err != nil {
			t.Fatal(err)
		}
		return set.ID
	}
	firewall, fabric, mixed := importSet(fw), importSet(nxos), importSet(fw, nxos)
	catalog := operator.OperationsForEnvironment("lab", artifacts)
	call := func(id string, input map[string]any, ok bool) json.RawMessage {
		t.Helper()
		doc, err := find(t, catalog, id).Invoke(t.Context(), input)
		if err != nil || (doc["status"] == "ok") != ok {
			t.Fatalf("%s: %v %v", id, doc, err)
		}
		result, err := json.Marshal(doc["result"])
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	var ids []string
	if err := json.Unmarshal(call("snapshot.list", nil, true), &ids); err != nil || !slices.Equal(ids, []string{firewall}) {
		t.Fatalf("shared snapshot list: %v, %v", ids, err)
	}
	if show := call("snapshot.show", map[string]any{"target": firewall}, true); !bytes.Contains(show, []byte("verified")) {
		t.Fatalf("lost native integrity check: %s", show)
	}
	for _, id := range []string{fabric, mixed} {
		for _, raw := range []json.RawMessage{
			call("snapshot.show", map[string]any{"target": id}, false),
			call("parse", map[string]any{"snapshot": id, "select": []string{"edge"}}, false),
		} {
			if string(raw) != "null" {
				t.Fatalf("foreign snapshot returned member data: %s", raw)
			}
		}
	}
	var out, diag bytes.Buffer
	if code := cli.RunOperation(t.Context(), []string{"snapshot", "list", "--environment=lab", "--json"}, &out, &diag); code != 0 ||
		!bytes.Contains(out.Bytes(), []byte(fabric)) || !bytes.Contains(out.Bytes(), []byte(mixed)) {
		t.Fatalf("standalone CLI changed: %d %s %s", code, &out, &diag)
	}
	write(filepath.Join(artifacts, "topology.yaml"), read("../testdata/cloudfw/topology.yaml"))
	write(filepath.Join(artifacts, "cloud.json"), read("../testdata/cloudfw/internet-in.json"))
	cloud := map[string]any{"topology": "topology.yaml", "cloud-target": "lab-internet-in"}
	call("cache.import", map[string]any{"file": "cloud.json", "topology": "topology.yaml", "cloud-target": "lab-internet-in"}, true)
	var refs []struct{ ID string }
	if err := json.Unmarshal(call("snapshot.list", cloud, true), &refs); err != nil || len(refs) != 1 {
		t.Fatalf("cloud snapshots: %v %v", refs, err)
	}
	cloud["target"] = refs[0].ID
	call("snapshot.show", cloud, true)
}

func TestArtifactOperations(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("GATEWORK_CONFIG_HOME", filepath.Join(home, "conf"))
	t.Setenv("GATEWORK_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("GATEWORK_ENVIRONMENT", "")
	dir := filepath.Join(home, "shared")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("../vendors/hillstone/testdata/basic.conf")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "edge.conf"), data, 0600); err != nil {
		t.Fatal(err)
	}
	catalog := operator.OperationsForEnvironment("", dir)
	registry, err := netop.NewRegistry(catalog)
	if err != nil {
		t.Fatal(err)
	}
	call := func(id string, args map[string]any) map[string]any {
		t.Helper()
		op := find(t, catalog, id)
		doc, err := op.Invoke(t.Context(), args)
		if err != nil {
			t.Fatal(err)
		}
		if req, _ := doc["request_id"].(string); req == "" || doc["schema"] != term.OperationSchema || doc["operation"] != op.ID {
			t.Fatalf("%s: invalid operation document: %v", id, doc)
		}
		if err := registry.ValidateResult(op.ID, doc); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		return doc
	}
	for _, name := range []string{"parse", "search", "search.plan", "order.verify", "block", "converge.plan", "migrate", "hits.import", "cache.import", "settings.import.preview", "change.cloud_review", "change.cloud_rollback"} {
		op := find(t, catalog, name)
		if op.Effect == "operator_cli" {
			t.Fatalf("%s only hands off", name)
		}
	}
	if out := call("parse", map[string]any{"device-config": "edge.conf", "vendor": "hillstone"}); out["status"] != "ok" {
		t.Fatal(out)
	}
	if out := call("objects", map[string]any{"device-config": "edge.conf", "vendor": "hillstone", "kind": "service"}); out["status"] != "ok" || out["result_version"] != json.Number("2") {
		t.Fatal(out)
	}
	for _, id := range []string{"search", "search.plan", "search.live"} {
		item := find(t, catalog, id)
		fields, _ := item.InputSchema["properties"].(map[string]any)
		if (fields["explain"] != nil) != (id == "search") {
			t.Errorf("%s explain availability", id)
		}
	}
	for _, mode := range []string{"strict", "inferred"} {
		out := call("search", map[string]any{
			"device-config": "edge.conf", "vendor": "hillstone", "strict": mode == "strict", "explain": true,
			"src": "10.0.0.5", "dst": "203.0.113.208", "service": "udp/53",
		})
		result, _ := out["result"].(map[string]any)
		if rows, ok := result["decision_details"].([]any); !ok || len(rows) == 0 {
			t.Fatalf("missing policy decisions: %v", result)
		}
		if result["evaluation_mode"] != mode {
			t.Errorf("operator search lost mode %s, got %v", mode, result["evaluation_mode"])
		}
	}
	for _, operation := range []string{"search.plan", "change.show_file"} {
		if out := call(operation, nil); out["status"] != "invalid" || out["result_version"] != 5 {
			t.Errorf("%s: %v", operation, out)
		}
	}
	if out := call("predefined-service", map[string]any{"vendor": "hillstone"}); out["status"] != "ok" {
		t.Fatal(out)
	}
	out := call("migrate.template", map[string]any{"device-config": "edge.conf", "vendor": "hillstone", "to": "paloalto"})
	if out["status"] != "ok" {
		t.Fatal(out)
	}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), dir) || strings.Contains(string(b), "firemon-operation-") {
		t.Fatalf("private staging path in %s", b)
	}
	var exported struct{ Artifacts []string }
	if err = json.Unmarshal(b, &exported); err != nil || len(exported.Artifacts) != 1 {
		t.Fatalf("template export: %s, %v", b, err)
	}
	if _, err = os.Stat(filepath.Join(dir, exported.Artifacts[0])); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"collect", "hits.collect", "search.live", "change.verify"} {
		tool := find(t, catalog, id)
		fields := tool.InputSchema["properties"].(map[string]any)
		for _, k := range []string{"environment", "host", "topology", "device-config", "ssh-user", "env-file", "cloud-snapshot", "journal"} {
			if _, ok := fields[k]; ok {
				t.Fatalf("%s accepts %s", id, k)
			}
		}
	}
	for _, args := range []map[string]any{{"device-config": "edge.conf", "vendor": "hillstone", "export": "scripts"}, {"device-config": "edge.conf", "vendor": "hillstone", "management-ip": "192.0.2.21", "export": true}} {
		got := call("converge.plan", args)
		if got["status"] == "invalid" || got["artifacts"] == nil {
			t.Fatalf("offline cleanup export: %v", got)
		}
	}
	page := find(t, catalog, "change.apply")
	if page.Effect != "operator_cli" || !slices.Equal(page.Route, []string{"firemon", "change", "--apply", "PLAN_DIGEST", "--confirm", "CONFIRM_DIGEST"}) {
		t.Fatal(page)
	}
	if out := call("change.apply", nil); out["status"] != "requires_operator" || out["result_version"] != 1 {
		t.Fatal(out)
	}
	if err = os.Symlink(filepath.Join(dir, ".."), filepath.Join(dir, "escape")); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(home, "other.conf"), data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range []map[string]any{{"device-config": "../other.conf"}, {"device-config": "escape/other.conf"}, {"environment": "other", "device-config": "edge.conf"}} {
		if got := call("parse", args)["status"]; got != "invalid" {
			t.Fatalf("accepted unsafe reference: %s", got)
		}
	}
	order := []byte(`{"members":[{"plan_file":"../../other.conf"}]}`)
	if err = os.WriteFile(filepath.Join(dir, "invalid.order"), order, 0600); err != nil {
		t.Fatal(err)
	}
	if got := call("order.verify", map[string]any{"file": "invalid.order"})["status"]; got != "invalid" {
		t.Fatalf("unsafe member: %s", got)
	}
	if got := call("hits.show", map[string]any{"name": "../other"})["status"]; got != "invalid" {
		t.Fatalf("unsafe member: %s", got)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = find(t, catalog, "parse").Invoke(cancelled, map[string]any{"device-config": "edge.conf"}); err == nil {
		t.Fatal("missing cancellation")
	}
}

func find(t *testing.T, catalog []netop.Operation, id string) netop.Operation {
	t.Helper()
	for _, op := range catalog {
		if op.ID == "firemon."+id {
			return op
		}
	}
	t.Fatalf("missing operation %s", id)
	return netop.Operation{}
}

// The transport decides which identities receive each permission. Verify
// that read/plan never double as collection, review or deployment rights.
func TestManagedPolicyAccess(t *testing.T) {
	catalog := operator.OperationsForEnvironment("lab", t.TempDir())
	for _, tc := range []struct{ id, permission, scope string }{
		{"search", "read", "environment"},
		{"search.plan", "plan", "environment"},
		{"change.plan", "plan", "environment"},
		{"search.live", "collect", "environment"},
		{"collect", "collect", "environment"},
		{"change.show_file", "sensitive_read", "environment"},
		{"order.verify", "sensitive_read", "environment"},
		{"change.verify", "verify", "receipt"},
		{"change.apply", "operator_cli", "environment"},
	} {
		op := find(t, catalog, tc.id)
		if permission, scope := op.ManagedAccess(); permission != tc.permission || scope != tc.scope {
			t.Errorf("%s: access %q/%q, want %q/%q", tc.id, permission, scope, tc.permission, tc.scope)
		}
		review, execute := op.ManagedChange()
		if tc.id == "change.apply" {
			if review == nil || execute == nil {
				t.Error("environment lost its separately managed deployment")
			}
		} else if review != nil || execute != nil {
			t.Errorf("%s unexpectedly exposes deployment", tc.id)
		}
	}
}

func TestFileAndCloudRoutes(t *testing.T) {
	t.Parallel()
	want := map[string][]string{
		"firemon.change.show_file":      {"--show", "FILE"},
		"firemon.change.cloud_review":   {"--plan", "--offline", "--plan-file", "PLAN_FILE", "--script", "REVIEWED_SCRIPT"},
		"firemon.change.cloud_rollback": {"--plan", "--offline", "--rollback-of", "PLAN_DIGEST"},
	}
	for _, catalog := range [][]netop.Operation{operator.Operations(), operator.OperationsForEnvironment("lab", t.TempDir())} {
		for id, flags := range want {
			i := slices.IndexFunc(catalog, func(o netop.Operation) bool { return o.ID == id })
			if i < 0 {
				t.Fatalf("missing %s", id)
			}
			if got := catalog[i].Route; !slices.Equal(got, append([]string{"firemon", "change"}, flags...)) {
				t.Errorf("%s route = %q", id, got)
			}
		}
	}
}
