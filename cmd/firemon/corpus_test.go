package main_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/gatework/firemon/internal/cli"
	"github.com/gatework/netops/v2/term"
)

// TestBinary_Corpus exercises the process entry point, including source
// selection, snapshot reload and the paired cleanup and migration files. Only aggregate
// outcomes may leave this test: command output contains device data.
func TestBinary_Corpus(t *testing.T) {
	dir := os.Getenv("FIREMON_CORPUS")
	if dir == "" {
		t.Skip("FIREMON_CORPUS not set")
	}
	bin := testBinary(t)
	digest := func() [sha256.Size]byte {
		t.Helper()
		data, err := os.ReadFile(bin)
		if err != nil {
			t.Fatal("reading the CLI artifact failed")
		}
		return sha256.Sum256(data)
	}
	before := digest()
	t.Cleanup(func() {
		if digest() != before {
			t.Error("CLI artifact changed during corpus replay")
		}
	})
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal("reading the corpus directory failed")
	}
	failures := map[string]int{}
	var devices, rules, ipv6Routes int
	for _, entry := range entries {
		if !entry.Type().IsRegular() || filepath.Ext(entry.Name()) != ".txt" {
			continue
		}
		path, err := filepath.Abs(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal("resolving a corpus path failed")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			failures["read"]++
			continue
		}
		// Select by independent native signatures, so an auto-detection
		// regression cannot make affected devices disappear from the gate.
		source, target := "hillstone", "paloalto"
		switch {
		case bytes.HasPrefix(data, []byte("Version 5.")), bytes.Contains(data, []byte("\nVersion 5.")):
		case bytes.HasPrefix(data, []byte("set rulebase security rules ")), bytes.Contains(data, []byte("\nset rulebase security rules ")):
			source, target = target, source
		default:
			continue
		}
		devices++
		var routes []ipv6Route
		if source == "hillstone" {
			routes = stoneIPv6Routes(string(data))
			ipv6Routes += len(routes)
		}
		member := binaryProbe{bin: bin, work: t.TempDir()}
		n, failed := member.backup(t, path, source, target, strconv.Itoa(devices), routes)
		rules += n
		if failed != "" {
			failures[failed]++
		}
	}
	t.Logf("process replay devices=%d rules=%d ipv6_routes=%d failures=%v", devices, rules, ipv6Routes, failures)
	if devices == 0 || len(failures) != 0 {
		t.Fail()
	}
}

// testBinary selects an explicitly supplied artifact or builds this checkout
// into a private directory. Test commands never replace the operator's CLI.
func testBinary(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("FIREMON_BIN")
	if bin == "" {
		bin = filepath.Join(t.TempDir(), "firemon")
		if err := exec.CommandContext(t.Context(), "go", "build", "-o", bin, ".").Run(); err != nil {
			t.Fatal("building the CLI failed")
		}
	} else {
		var err error
		if bin, err = filepath.Abs(bin); err != nil {
			t.Fatal("resolving the CLI path failed")
		}
	}
	return bin
}

type binaryProbe struct{ bin, work string }

type binaryDocument struct {
	Schema        string
	Operation     string
	RequestID     string `json:"request_id"`
	ResultVersion int    `json:"result_version"`
	Generated     string
	Result        json.RawMessage
	Issues        []struct{ Field string }
}

func (d binaryDocument) matches(operation string, version int) bool {
	return d.Schema == term.OperationSchema && d.Operation == operation && d.ResultVersion == version &&
		d.Generated != "" && d.RequestID != ""
}

func (p binaryProbe) json(t *testing.T, result any, report string, args ...string) int {
	t.Helper()
	out, code := p.run(t, append(args, "--json")...)
	var doc binaryDocument
	if json.Unmarshal(out, &doc) != nil || !doc.matches("firemon."+report, cli.ResultVersion(report)) ||
		json.Unmarshal(doc.Result, result) != nil {
		return -1
	}
	return code
}

func (p binaryProbe) run(t *testing.T, args ...string) ([]byte, int) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), p.bin, args...)
	cmd.Dir = p.work
	cmd.Env = []string{"HOME=" + p.work, "TZ=UTC", "EXPECT_RECORD=off", "GATEWORK_ENVIRONMENT=lab"}
	out, err := cmd.Output()
	if err == nil {
		return out, 0
	}
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		return out, exit.ExitCode()
	}
	return nil, -1
}

func initLab(t *testing.T, home string) string {
	t.Helper()
	root := filepath.Join(home, ".gatework")
	profiles := filepath.Join(root, "environments", "lab", "config")
	if err := os.MkdirAll(profiles, 0700); err != nil {
		t.Fatal("creating environment directory failed")
	}
	if err := os.WriteFile(filepath.Join(root, "gatework.yml"), []byte("layout_version: 3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return profiles
}

// importMember archives one configuration under a synthetic physical identity.
func (p binaryProbe) importMember(t *testing.T, path, platform, name string, flags ...string) string {
	t.Helper()
	backups := filepath.Join(p.work, "import")
	profiles := initLab(t, p.work)
	if err := os.MkdirAll(backups, 0700); err != nil {
		t.Fatal("creating backup directory failed")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("reading backup failed")
	}
	if platform == "paloalto" {
		platform = "palo_alto"
	}
	for file, data := range map[string][]byte{
		filepath.Join(profiles, "environment.yml"):     []byte("inventory: devices.yml\n"),
		filepath.Join(profiles, "devices.yml"):         []byte("devices:\n  - {id: " + name + ", name: " + name + ", mgmt: 192.0.2.30, platform: " + platform + "}\n"),
		filepath.Join(backups, name+"-192.0.2.30.txt"): raw,
	} {
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal("writing import fixture failed")
		}
	}
	var r struct{ Snapshot string }
	args := append([]string{"cache", "import", backups, "--environment", "lab"}, flags...)
	if p.json(t, &r, "cache.import", args...) != 0 || r.Snapshot == "" {
		t.Fatal("importing configuration snapshot failed")
	}
	return r.Snapshot
}

func (p binaryProbe) backup(t *testing.T, path, source, target, name string, routes []ipv6Route) (int, string) {
	t.Helper()
	type summary struct {
		Vendor, Fingerprint string
		Counts              struct{ Rules int }
	}
	var file, snap summary
	id := p.importMember(t, path, source, "member")
	if p.json(t, &file, "parse", "parse", "--device-config", path) != 0 || file.Vendor != source || len(file.Fingerprint) != 64 {
		return 0, "parse"
	}
	if p.json(t, &snap, "parse", "parse", "--snapshot", id) != 0 || snap != file {
		return file.Counts.Rules, "snapshot"
	}
	if !p.sameHealth(t, id, snap.Counts.Rules) {
		return file.Counts.Rules, "health_sources"
	}
	if failed := p.cleanup(t, id, snap.Fingerprint); failed != "" {
		return file.Counts.Rules, failed
	}
	dir := filepath.Join(p.work, "migration-"+name)
	var draft struct {
		Commands      []string
		Disabled      []string `json:"disabled_denies"`
		DisabledNATs  []string `json:"disabled_nats"`
		NeedsReview   bool     `json:"needs_review"`
		Readback      string   `json:"readback_fingerprint"`
		ReadbackIssue string   `json:"readback_issue"`
	}
	code := p.json(t, &draft, "migrate", "migrate", "--snapshot", id, "--to", target, "--out", dir)
	needsReview := len(draft.Disabled) > 0 || len(draft.DisabledNATs) > 0 || draft.ReadbackIssue != ""
	if draft.NeedsReview != needsReview || (code != 0 && code != 4) || (code == 4) != needsReview || (draft.Readback == "" && draft.ReadbackIssue == "") {
		return file.Counts.Rules, "migration_status"
	}
	short, shortCode := p.run(t, "migrate", "--snapshot", id, "--to", target)
	if shortCode != code || !bytes.Contains(short, []byte("禁用的拒绝策略："+strconv.Itoa(len(draft.Disabled))+" 条")) ||
		!bytes.Contains(short, []byte("需人工恢复的 NAT："+strconv.Itoa(len(draft.DisabledNATs))+" 条")) ||
		bytes.Count(short, []byte("\n")) > 10 || bytes.Contains(short, []byte("需人工复核")) != needsReview {
		return file.Counts.Rules, "migration_summary"
	}
	if !nativeIPv6RoutesMatch(routes, draft.Commands) {
		return file.Counts.Rules, "ipv6_route_family"
	}
	if !matchesCommands(filepath.Join(dir, "commands.txt"), draft.Commands) {
		return file.Counts.Rules, "migration_commands"
	}
	report, err := os.ReadFile(filepath.Join(dir, "report.txt"))
	if err != nil || len(report) == 0 || (draft.Readback != "" && !bytes.Contains(report, []byte(draft.Readback))) {
		return file.Counts.Rules, "migration_report"
	}
	return file.Counts.Rules, ""
}

func (p binaryProbe) sameHealth(t *testing.T, id string, rules int) bool {
	t.Helper()
	type device struct {
		Counts map[string]int
		Score  json.RawMessage
	}
	type assessment struct {
		Summary struct {
			Members int `json:"physical_members"`
			Targets int `json:"evaluated_targets"`
			Rules   int
		}
		Devices []device
	}
	var file, snap assessment
	if p.json(t, &file, "health", "health", "--environment", "lab", "--offline") != 0 ||
		p.json(t, &snap, "health", "health", "--snapshot", id) != 0 ||
		file.Summary != snap.Summary || file.Summary.Members != 1 || file.Summary.Targets != 1 ||
		file.Summary.Rules != rules || len(file.Devices) != 1 || len(snap.Devices) != 1 {
		return false
	}
	f, s := file.Devices[0], snap.Devices[0]
	return f.Counts["rules"] == rules && maps.Equal(f.Counts, s.Counts) &&
		len(f.Score) > 0 && bytes.Equal(f.Score, s.Score)
}

func (p binaryProbe) cleanup(t *testing.T, id, baseline string) string {
	t.Helper()
	dir := filepath.Join(p.work, "cleanup")
	var reports []struct {
		Baseline string
		Files    []string
		Plan     *struct{ Verified bool }
		Script   *struct{ Commands, Rollback []string }
	}
	code := p.json(t, &reports, "converge.plan", "converge", "plan", "--snapshot", id, "--out", dir)
	if (code != 0 && code != 4) ||
		len(reports) != 1 || reports[0].Baseline != baseline {
		return "cleanup_status"
	}
	report := reports[0]
	unverified := report.Plan != nil && !report.Plan.Verified
	if (code == 4) != unverified || (unverified && report.Script != nil) {
		return "cleanup_proof"
	}
	if report.Script == nil || len(report.Script.Commands) == 0 {
		if len(report.Files) != 0 {
			return "unexpected_cleanup_files"
		}
		return ""
	}
	if len(report.Files) != 2 || report.Files[0] == report.Files[1] {
		return "cleanup_pair"
	}
	for i, lines := range [][]string{report.Script.Commands, report.Script.Rollback} {
		path := report.Files[i]
		rel, err := filepath.Rel(dir, path)
		if err != nil || !filepath.IsLocal(rel) || !matchesCommands(path, lines) {
			return "cleanup_contents"
		}
	}
	return ""
}

func matchesCommands(path string, lines []string) bool {
	body, err := os.ReadFile(path)
	return err == nil && string(body) == strings.Join(lines, "\n")+"\n"
}

// Inspect the unambiguous StoneOS prefix/gateway form and the actual PAN-OS
// command hierarchy independently of both vendor implementations.
type ipv6Route struct {
	destination netip.Prefix
	gateway     netip.Addr
}

func stoneIPv6Routes(raw string) []ipv6Route {
	var routes []ipv6Route
	for line := range strings.Lines(raw) {
		fields := strings.Fields(line)
		if len(fields) != 4 || fields[0] != "ipv6" || fields[1] != "route" {
			continue
		}
		dst, err := netip.ParsePrefix(fields[2])
		gw, gwErr := netip.ParseAddr(fields[3])
		if err == nil && gwErr == nil && dst.Addr().Is6() && gw.Is6() {
			routes = append(routes, ipv6Route{dst.Masked(), gw})
		}
	}
	return routes
}

func nativeIPv6RoutesMatch(want []ipv6Route, commands []string) bool {
	if len(want) == 0 {
		return true
	}
	byPath := make(map[string]ipv6Route)
	for _, cmd := range commands {
		if !strings.Contains(cmd, " routing-table ipv6 static-route ") {
			continue
		}
		if path, value, ok := strings.Cut(cmd, " destination "); ok {
			r := byPath[path]
			r.destination, _ = netip.ParsePrefix(value)
			byPath[path] = r
		}
		if path, value, ok := strings.Cut(cmd, " nexthop ipv6-address "); ok {
			r := byPath[path]
			r.gateway, _ = netip.ParseAddr(value)
			byPath[path] = r
		}
	}
	counts := make(map[ipv6Route]int)
	for _, r := range byPath {
		counts[r]++
	}
	for _, r := range want {
		if counts[r] == 0 {
			return false
		}
		counts[r]--
	}
	return true
}
