package main_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/gatework/firemon/health"
	"github.com/gatework/firemon/internal/cli"
	"github.com/gatework/firemon/internal/corpus"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/netops/v2/term"
)

// TestBinary_Corpus exercises the process entry point, including source
// selection, snapshot reload and the paired cleanup and migration files. Only aggregate
// outcomes may leave this test: command output contains device data.
func TestBinary_Corpus(t *testing.T) {
	var bin string
	corpus.Check(t, func(f corpus.File, counts map[string]int) bool {
		if bin == "" {
			bin = checkedBinary(t)
		}
		p := binaryProbe{bin: bin, work: t.TempDir()}
		return p.checkBackup(t, f, counts)
	})
}

func checkedBinary(t *testing.T) string {
	t.Helper()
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
	return bin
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
	Status        string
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
	if json.Unmarshal(out, &doc) != nil || doc.Status != term.OutcomeStatus(code) || !doc.matches("firemon."+report, cli.ResultVersion(report)) ||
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

func prepareLab(home string) (string, error) {
	root := filepath.Join(home, ".gatework")
	profiles := filepath.Join(root, "environments", "lab", "config")
	if err := os.MkdirAll(profiles, 0700); err != nil {
		return "", err
	}
	return profiles, os.WriteFile(filepath.Join(root, "gatework.yml"), []byte("layout_version: 3\n"), 0600)
}

// Both file and snapshot probes use the same bytes. Neither the original
// filename nor the source directory is passed to a subprocess.
func (p binaryProbe) prepare(raw []byte, platform, name string) (string, error) {
	backups := filepath.Join(p.work, "import")
	profiles, err := prepareLab(p.work)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(backups, 0700); err != nil {
		return "", err
	}
	if platform == "paloalto" {
		platform = "palo_alto"
	}
	path := filepath.Join(backups, name+"-192.0.2.30.txt")
	for file, data := range map[string][]byte{
		filepath.Join(profiles, "environment.yml"): []byte("inventory: devices.yml\n"),
		filepath.Join(profiles, "devices.yml"):     []byte("devices:\n  - {id: " + name + ", name: " + name + ", mgmt: 192.0.2.30, platform: " + platform + "}\n"),
		path:                                       raw,
	} {
		if err := os.WriteFile(file, data, 0600); err != nil {
			return "", err
		}
	}
	return path, nil
}

type importedBackup struct {
	Snapshot string
	Updated  *int
	Members  []snapshot.Member
}

func (p binaryProbe) importBackup(t *testing.T, dir string, flags ...string) (importedBackup, bool) {
	t.Helper()
	var r importedBackup
	args := append([]string{"cache", "import", dir, "--environment", "lab"}, flags...)
	code := p.json(t, &r, "cache.import", args...)
	return r, code == 0 && evidence.Digest(r.Snapshot).Valid() && len(r.Members) == 1
}

type parsedBackup struct {
	Vendor, Fingerprint string
	Counts              struct{ Rules int }
}

func (p binaryProbe) checkBackup(t *testing.T, f corpus.File, counts map[string]int) bool {
	t.Helper()
	path, err := p.prepare(f.Data, f.Platform, "member")
	if err != nil {
		counts["prepare"]++
		return false
	}
	var file, snap parsedBackup
	if p.json(t, &file, "parse", "parse", "--device-config", path) != 0 || file.Vendor != f.Platform || !evidence.Digest(file.Fingerprint).Valid() {
		counts["parse"]++
		return false
	}
	counts["rules"] += file.Counts.Rules
	r, ok := p.importBackup(t, filepath.Dir(path))
	if !ok {
		counts["import"]++
		return false
	}
	// A loose backup has no receipt. Its mtime may date a snapshot but
	// cannot promote that snapshot to a device observation.
	m := r.Members[0]
	if r.Updated == nil || *r.Updated != 0 || m.Status != "available" || m.TimeBasis != "file_mtime" || m.Source != "" || m.Digest != evidence.DigestOf(f.Data) {
		counts["import_evidence"]++
		return false
	}
	if p.json(t, &snap, "parse", "parse", "--snapshot", r.Snapshot) != 0 || snap != file {
		counts["snapshot"]++
		return false
	}
	var routes []ipv6Route
	target := "hillstone"
	if f.Platform == "hillstone" {
		target = "paloalto"
		routes = stoneIPv6Routes(string(f.Data))
		counts["ipv6_routes"] += len(routes)
	}

	// Once the source is pinned, a failure in any one of these independent
	// commands must not hide failures in the other two.
	ok = true
	for _, failure := range []string{
		p.sameHealth(t, r.Snapshot, file.Counts.Rules, counts, "--device-config", path),
		p.cleanup(t, r.Snapshot, file.Fingerprint, counts),
		p.migration(t, r.Snapshot, target, routes, counts),
	} {
		if failure != "" {
			counts[failure]++
			ok = false
		}
	}
	return ok
}

type coverageGap struct {
	Reason, Detail string
	VirtualSystem  string `json:"virtual_system"`
}

type assessment struct {
	Summary struct {
		Members                  int `json:"physical_members"`
		Targets                  int `json:"evaluated_targets"`
		Rules, Safe, Ineffective int
	}
	Devices      []health.Device
	CoverageGaps []coverageGap `json:"coverage_gaps"`
}

func reviewExit(code int, review bool) bool {
	return code == 0 && !review || code == term.ExitUndecided && review
}

func (a assessment) valid(code, rules int) bool {
	if len(a.Devices) != 1 || a.Summary.Members != 1 || a.Summary.Targets != 1 || a.Summary.Rules != rules {
		return false
	}
	d := a.Devices[0]
	for _, gap := range a.CoverageGaps {
		if gap.Reason == "" {
			return false
		}
	}
	return d.Counts.Rules == rules && d.Counts.Safe == a.Summary.Safe && d.Counts.Ineffective == a.Summary.Ineffective &&
		d.ScoreReason == d.Counts.ScoreReason() && cmp.Equal(d.Score, health.Assess(d.Counts)) &&
		reviewExit(code, d.Score == nil || len(a.CoverageGaps) > 0)
}

func (p binaryProbe) sameHealth(t *testing.T, id string, rules int, counts map[string]int, source ...string) string {
	t.Helper()
	var file, snap assessment
	code := p.json(t, &file, "health", append([]string{"health"}, source...)...)
	snapCode := p.json(t, &snap, "health", "health", "--snapshot", id)
	if !file.valid(code, rules) || !snap.valid(snapCode, rules) {
		return "health_status"
	}
	// The original hostname and the synthetic inventory name can differ.
	file.Devices[0].Cluster, snap.Devices[0].Cluster = "", ""
	if !cmp.Equal(file, snap) {
		return "health_sources"
	}
	if code == term.ExitUndecided {
		counts["health_reviews"]++
	}
	return ""
}

type migrationDraft struct {
	Commands      []string
	Disabled      []string                                `json:"disabled_denies"`
	DisabledNATs  []string                                `json:"disabled_nats"`
	NeedsReview   *bool                                   `json:"needs_review"`
	Readback      string                                  `json:"readback_fingerprint"`
	ReadbackIssue string                                  `json:"readback_issue"`
	ReviewIssues  []struct{ Code, Reason, Source string } `json:"review_issues"`
}

func (d migrationDraft) valid(code int) bool {
	needsReview := len(d.Disabled) > 0 || len(d.DisabledNATs) > 0 || d.ReadbackIssue != "" || len(d.ReviewIssues) > 0
	for _, issue := range d.ReviewIssues {
		if issue.Code == "" || issue.Reason == "" {
			return false
		}
	}
	return d.NeedsReview != nil && *d.NeedsReview == needsReview && reviewExit(code, needsReview) &&
		(evidence.Digest(d.Readback).Valid() || d.Readback == "" && d.ReadbackIssue != "")
}

func (d migrationDraft) matchesSummary(short []byte) bool {
	named := 0
	for _, issue := range d.ReviewIssues {
		if issue.Source != "" {
			named++
		}
	}
	return bytes.Contains(short, []byte("\n需复核的配置项：")) == (named > 0) &&
		bytes.Contains(short, []byte("禁用的拒绝策略："+strconv.Itoa(len(d.Disabled))+" 条")) &&
		bytes.Contains(short, []byte("需人工恢复的 NAT："+strconv.Itoa(len(d.DisabledNATs))+" 条")) &&
		(named == 0 || bytes.Contains(short, []byte("需复核的配置项："+strconv.Itoa(named)+" 条"))) &&
		bytes.Count(short, []byte("\n")) <= 10 && bytes.Contains(short, []byte("\n结论：需人工复核")) == *d.NeedsReview
}

func (p binaryProbe) migration(t *testing.T, id, target string, routes []ipv6Route, counts map[string]int) string {
	t.Helper()
	dir := filepath.Join(p.work, "migration")
	var draft migrationDraft
	code := p.json(t, &draft, "migrate", "migrate", "--snapshot", id, "--to", target, "--output", dir)
	if !draft.valid(code) {
		return "migration_status"
	}
	short, shortCode := p.run(t, "migrate", "--snapshot", id, "--to", target)
	if shortCode != code || !draft.matchesSummary(short) {
		return "migration_summary"
	}
	if !nativeIPv6RoutesMatch(routes, draft.Commands) {
		return "ipv6_route_family"
	}
	if !matchesCommands(filepath.Join(dir, "commands.txt"), draft.Commands) {
		return "migration_commands"
	}
	report, err := os.ReadFile(filepath.Join(dir, "report.txt"))
	if err != nil || len(report) == 0 || (draft.Readback != "" && !bytes.Contains(report, []byte(draft.Readback))) ||
		bytes.Count(report, []byte("\n需复核 ")) != len(draft.ReviewIssues) || bytes.Contains(report, []byte("\n结论：需人工复核")) != *draft.NeedsReview {
		return "migration_report"
	}
	if code == term.ExitUndecided {
		counts["migration_reviews"]++
	}
	return ""
}

type cleanupReport struct {
	Baseline     string
	Files        []string
	ReviewReason string       `json:"review_reason"`
	CoverageGap  *coverageGap `json:"coverage_gap"`
	Plan         *struct {
		Kind, Status, Baseline string
		Verified               bool
	}
	Script *struct{ Commands, Rollback []string }
}

func (p binaryProbe) cleanup(t *testing.T, id, baseline string, counts map[string]int) string {
	t.Helper()
	dir := filepath.Join(p.work, "cleanup")
	var reports []cleanupReport
	code := p.json(t, &reports, "converge.plan", "converge", "plan", "--snapshot", id, "--output", dir)
	if failure := checkCleanup(dir, baseline, reports, code); failure != "" {
		return failure
	}
	if code == term.ExitUndecided {
		counts["cleanup_reviews"]++
	}
	return ""
}

func checkCleanup(dir, baseline string, reports []cleanupReport, code int) string {
	if len(reports) == 0 {
		return "cleanup_status"
	}
	review := false
	evaluated := false
	var paths []string
	for _, r := range reports {
		if r.CoverageGap != nil {
			if r.CoverageGap.Reason == "" || r.ReviewReason == "" || r.Plan != nil || r.Script != nil || len(r.Files) != 0 {
				return "cleanup_gap"
			}
			review = true
			continue
		}
		if evaluated || r.Baseline != baseline {
			return "cleanup_baseline"
		}
		evaluated = true
		if r.Plan != nil && (r.Plan.Kind != "cleanup" || r.Plan.Baseline != baseline) {
			return "cleanup_baseline"
		}
		if r.ReviewReason != "" || r.Plan != nil && !r.Plan.Verified {
			review = true
			if r.Script != nil || len(r.Files) != 0 {
				return "cleanup_proof"
			}
			continue
		}
		if r.Plan == nil {
			return "cleanup_proof"
		}
		if r.Plan.Status == "no-change" && r.Script == nil && len(r.Files) == 0 {
			continue
		}
		if r.Plan.Status != "change" || r.Script == nil || len(r.Script.Commands) == 0 || len(r.Script.Rollback) == 0 ||
			len(r.Files) != 2 || r.Files[0] == r.Files[1] {
			return "cleanup_pair"
		}
		paths = r.Files
		for i, lines := range [][]string{r.Script.Commands, r.Script.Rollback} {
			if filepath.Dir(paths[i]) != dir || !matchesCommands(paths[i], lines) {
				return "cleanup_contents"
			}
		}
	}
	if !reviewExit(code, review) {
		return "cleanup_status"
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "cleanup_directory"
	}
	for _, e := range entries {
		if e.Name() != ".firemon-cleanup.lock" && !slices.Contains(paths, filepath.Join(dir, e.Name())) {
			return "unexpected_cleanup_files"
		}
	}
	return ""
}

func matchesCommands(path string, lines []string) bool {
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return false
	}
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
