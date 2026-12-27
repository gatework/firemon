package configuration

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"time"
	"unicode/utf8"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/platform"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/archive"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/disk"
	"github.com/gatework/netops/v2/store/snapshot"
)

// ImportRequest identifies a backup directory and its expected physical scope.
// An empty roster discovers supported firewalls in the backup. DryRun verifies
// and computes the same ID without writing files.
type ImportRequest struct {
	Directory    string
	Scope        Scope
	DryRun       bool
	observations map[string]Observation
}

// Import verifies the backup, preserves missing or conflicting members and
// publishes a content-addressed set. Per-member evidence gaps are returned on
// the set. A storage, integrity or cancellation error prevents a new publication.
func (a Archive) Import(ctx context.Context, req ImportRequest) (*SnapshotSet, error) {
	return a.importDirectory(ctx, req, "import")
}

type importBatch struct {
	now          time.Time
	observations map[string]Observation
	set          SnapshotSet
	manifest     manifest
	staging      *store.Store
	configs      *store.Store
	receipts     []backup.FileReceipt
}

func (a Archive) importDirectory(ctx context.Context, req ImportRequest, origin string) (*SnapshotSet, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := a.validateImport(req); err != nil {
		return nil, err
	}
	dir, err := backup.Open(ctx, req.Directory)
	if err != nil {
		return nil, err
	}
	discovered := req.Scope.Targets == nil
	if discovered {
		req.Scope.Targets, err = discover(ctx, dir)
		if err != nil {
			return nil, err
		}
	}
	scope, err := req.Scope.normalized()
	if err != nil {
		return nil, err
	}
	if len(scope.Targets) == 0 {
		return nil, errors.New("configuration: no physical firewall targets")
	}
	b := importBatch{
		now: a.now(), observations: req.observations,
		set: SnapshotSet{Environment: a.Environment, Origin: origin, ModelVersion: firemon.ModelVersion, Topology: yamlfile.File{IgnoreOwnershipRoutes: scope.IgnoreOwnershipRoutes, ExcludeRouteOwnership: scope.ExcludeRouteOwnership}},
		manifest: manifest{Manifest: snapshot.Manifest{Schema: snapshot.Schema, Environment: a.Environment, Kind: "configuration"}, Interpretation: &interpretation{
			Version: 1, ModelVersion: firemon.ModelVersion, Origin: origin, IgnoreOwnershipRoutes: scope.IgnoreOwnershipRoutes, ExcludeRouteOwnership: scope.ExcludeRouteOwnership}},
	}
	if origin == "import" {
		b.set.ImportedAt = b.now
	}
	if discovered {
		b.manifest.Interpretation.ScopeDiscovered = true
		b.set.Gaps = append(b.set.Gaps, Gap{Reason: "expected_roster_unavailable"})
	}
	if !req.DryRun {
		parent, err := store.Open(a.directory())
		if err != nil {
			return nil, err
		}
		tmp, err := os.MkdirTemp(parent.Root(), ".firemon-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(tmp)
		if err := b.begin(ctx, tmp, scope.Targets); err != nil {
			return nil, err
		}
	}
	if err := b.readTargets(ctx, dir, scope.Targets); err != nil {
		return nil, err
	}
	b.inferClusters()
	b.set.Skipped = b.manifest.Skipped
	body, err := json.Marshal(b.manifest)
	if err != nil {
		return nil, err
	}
	b.set.ID = string(evidence.DigestOf(body))
	b.set.bindEvidence()
	if err := b.set.inventory(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.DryRun {
		return &b.set, nil
	}
	return b.publish(ctx, a, body)
}

func (a Archive) validateImport(req ImportRequest) error {
	if req.Directory == "" {
		return errors.New("configuration: backup directory required")
	}
	return a.check()
}

func (b *importBatch) begin(ctx context.Context, tmp string, scope []Target) error {
	var err error
	b.staging, err = store.Open(tmp)
	if err != nil {
		return err
	}
	b.configs, err = store.Open(filepath.Join(tmp, "configurations"))
	if err != nil {
		return err
	}
	targets := make([]device.Device, len(scope))
	for i, t := range scope {
		targets[i] = t.Device
	}
	if err := backup.Begin(ctx, b.configs, targets); err != nil {
		return err
	}
	return nil
}

func (b *importBatch) readTargets(ctx context.Context, dir *backup.Directory, targets []Target) error {
	rows := dir.Records()
	records := map[netip.Addr]backup.Record{}
	selected := map[netip.Addr]bool{}
	for _, r := range rows {
		records[r.Host] = r
	}
	v := dir.Verification()
	for _, t := range targets {
		selected[t.Device.Mgmt] = true
		if err := b.add(ctx, v, t, records[t.Device.Mgmt]); err != nil {
			return err
		}
	}
	for _, r := range rows {
		if !selected[r.Host] {
			b.manifest.Skipped = append(b.manifest.Skipped, r.Host)
		}
	}
	return nil
}

func (b *importBatch) publish(ctx context.Context, a Archive, body []byte) (*SnapshotSet, error) {
	if err := backup.Finish(ctx, b.configs, b.receipts); err != nil {
		return nil, err
	}
	if _, err := b.staging.Write(ctx, "manifest.json", body); err != nil {
		return nil, err
	}
	if b.set.Origin == "import" {
		if _, err := b.staging.WriteJSON(ctx, "import.json", importReceipt{ID: b.set.ID, At: b.set.ImportedAt}); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// A successful rename exposes the whole set. A retry/concurrent writer
	// reopens and checks the winner including its original import clock.
	if err := os.Rename(b.staging.Root(), filepath.Join(a.directory(), b.set.ID)); err != nil {
		reopened, openErr := a.OpenSnapshotSet(ctx, b.set.ID)
		if openErr != nil {
			return nil, errors.Join(err, openErr)
		}
		return reopened, nil
	}
	if err := disk.SyncDir(a.directory()); err != nil {
		return nil, err
	}
	return &b.set, nil
}

type importReceipt struct {
	ID string    `json:"snapshot"`
	At time.Time `json:"imported_at"`
}

func discover(ctx context.Context, dir *backup.Directory) ([]Target, error) {
	var out []Target
	verify := dir.Verification()
	for _, r := range dir.Records() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		d := r.Device()
		if d.Platform == "" && r.Status == backup.StatusAvailable {
			raw, _, err := verify.Read(ctx, r.Host)
			if err != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				continue
			}
			v, _ := platform.IdentifyConfig(raw)
			d.Platform = v.PlatformKey()
			if d.ID == d.Mgmt.String() {
				d.ID = cmp.Or(d.Name, d.ID)
			}
		}
		if _, err := vendorOf(d); err == nil {
			out = append(out, Target{Device: d})
		}
	}
	return out, nil
}

func (b *importBatch) add(ctx context.Context, verify *backup.Verification, t Target, r backup.Record) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	row := importMember(t.Device, r)
	raw, r, err := readImportSource(ctx, verify, &row, t.Device.Mgmt, r, b.set.Origin == "collect")
	if err != nil {
		return err
	}
	obs := b.observations[t.Device.ID]
	if row.Status == "available" && row.TimeBasis == "observation" && row.ObservedAt.After(b.now) {
		row = snapshot.Member{Device: t.Device, Status: "invalid", Reason: "future_observation"}
		raw = ""
	}
	if row.Status == "available" && b.set.Origin == "collect" {
		obs.Text = raw
		if !obs.confirms(t.Device, r, b.now) {
			row = snapshot.Member{Device: t.Device, Status: "invalid", Reason: "unconfirmed_collection"}
			raw = ""
		}
	}
	m := Member{Member: row, Topology: t.Topology, TopologyDeclared: t.topologyDeclared, Raw: raw}
	ref := modelRef{DeviceID: t.Device.ID, Topology: t.Topology, TopologyDeclared: t.topologyDeclared}
	receipt := backup.FileReceipt{Selection: backup.Target(t.Device), Status: row.Status, Code: row.Reason}
	if row.Status == "available" {
		var err error
		ref, err = buildModel(ctx, &m, t)
		if err != nil {
			return err
		}
		if b.set.Origin == "collect" {
			m.bindProbes(&ref, &obs, b.now)
		}
		for _, view := range m.Views {
			digest, err := b.saveModel(ctx, view, m.Platform.Services)
			if err != nil {
				return err
			}
			if m.Config != nil {
				ref.Digest = digest
			} else {
				ref.Views = append(ref.Views, viewRef{VirtualSystem: view.VirtualSystem, Digest: digest})
			}
		}

		if b.configs != nil {
			receipt, err = backup.Save(ctx, b.configs, t.Device, []byte(raw), row.ObservedAt, r.Source)
			if err != nil {
				return err
			}
			receipt.TimeBasis = r.TimeBasis
		}
	}
	receipt.SessionIdentity = row.Identity
	b.manifest.Members = append(b.manifest.Members, row)
	b.manifest.Interpretation.Members = append(b.manifest.Interpretation.Members, ref)
	b.set.append(m, ref.Issue)
	b.receipts = append(b.receipts, receipt)
	return nil
}

// A pinned copy is not a live session proof. Preserve adverse evidence and
// the original source as part of the immutable NetOps manifest.
func importMember(d device.Device, r backup.Record) snapshot.Member {
	row := snapshot.Member{Device: d, Status: string(r.Status), Reason: r.Reason}
	if r.SessionIdentity == cache.IdentityMismatch || r.SessionIdentity == cache.IdentityUnavailable {
		row.Identity = r.SessionIdentity
	}
	switch {
	case !r.Host.IsValid():
		row.Status, row.Reason = "missing", "not_in_source"
	case !r.Matches(d):
		row.Status, row.Reason = "identity_conflict", "identity_conflict"
	case r.Status == backup.StatusAvailable:
		if r.Source != "" && !r.Source.Available() {
			row.Status, row.Reason = "invalid", "invalid_receipt"
		} else {
			row.Source = r.Source
		}
	}
	return row
}

func readImportSource(ctx context.Context, verify *backup.Verification, row *snapshot.Member, host netip.Addr, r backup.Record, collected bool) (string, backup.Record, error) {
	var raw string
	if row.Status == "available" {
		var err error
		raw, r, err = verify.Read(ctx, host)
		if err := ctx.Err(); err != nil {
			return "", r, err
		}
		if err != nil || r.Status != backup.StatusAvailable || len(raw) == 0 || !utf8.ValidString(raw) {
			row.Status, row.Reason = "invalid", cmp.Or(r.Reason, "file_unreadable")
			raw = ""
		} else if collected && (r.TimeBasis != "observation" || r.Source != cache.SourceCollected || r.Digest == "" || r.CapturedAt.IsZero()) {
			row.Status, row.Reason = "invalid", "unconfirmed_collection"
			raw = ""
		} else {
			row.ObservedAt, row.TimeBasis, row.Digest = r.CapturedAt.UTC(), r.TimeBasis, evidence.DigestString(raw)
		}
	}
	return raw, r, nil
}

func (b *importBatch) saveModel(ctx context.Context, cfg *firemon.Config, book firemon.ServiceBook) (string, error) {
	body, err := filestore.EncodeModel(cfg, book)
	if err != nil {
		return "", err
	}
	hash := string(evidence.DigestOf(body))
	if b.staging != nil {
		_, err = b.staging.Write(ctx, "models/"+hash+".json", body)
	}
	return hash, err
}

func (s *SnapshotSet) append(m Member, issue string) {
	if issue == "" {
		switch {
		case m.Status != "available":
			issue = cmp.Or(m.Reason, m.Status)
		case m.Identity == cache.IdentityUnavailable:
			issue = "identity_unavailable"
		case m.TimeBasis == "observation" && m.Source == "":
			issue = "observation_source_unavailable"
		}
	}
	if issue != "" {
		s.Gaps = append(s.Gaps, Gap{ClusterID: m.Topology.Membership().ClusterName(), Member: m.Device.ID, Reason: issue})
	}
	s.Members = append(s.Members, m)
	s.Topology.Firewalls = append(s.Topology.Firewalls, m.Topology)
}

// Preserve the exact binding independently of the public projection. A
// caller editing labels, a timestamp or the time basis cannot promote bytes
// under another cache key.
type observationIdentity struct {
	parsed      bool
	source      cache.Source
	session     cache.IdentityStatus
	environment string
	key         string
	digest      evidence.Digest
	at          time.Time
}

func (m *Member) identity(environment string) observationIdentity {
	return observationIdentity{
		environment: environment, key: store.DeviceKey(m.Device, m.Device.Labels["view"]),
		parsed: len(m.Views) > 0, source: m.Source, session: m.Identity, digest: m.Digest, at: m.ObservedAt.UTC(),
	}
}

func (s *SnapshotSet) bindEvidence() {
	s.byHost = make(map[netip.Addr]int, len(s.Members))
	for i := range s.Members {
		m := &s.Members[i]
		// Keep the first occurrence, including unavailable members. Index
		// positions so raw evidence and parsed models stay in one place.
		if _, found := s.byHost[m.Device.Mgmt]; !found {
			s.byHost[m.Device.Mgmt] = i
		}
		m.Evidence = inventory.Evidence{Source: "snapshot", SnapshotID: s.ID, ImportedAt: s.ImportedAt, HA: m.Evidence.HA}
		if m.TimeBasis == "observation" {
			m.Evidence.CollectedAt = m.ObservedAt
			m.verified = m.identity(s.Environment)
		}
		if m.Firewall != nil {
			m.Evidence.Fingerprint = m.Firewall.Fingerprint()
		}
	}
}

// UpdateCache merges the pinned raw configurations by their recorded time,
// preserving newer observations already held by the shared NetOps live cache.
// Reused and fallback bytes, adverse identity evidence and older manifests
// without a source remain available for historical analysis only.
func (a Archive) UpdateCache(ctx context.Context, s *SnapshotSet, preview bool) (int, error) {
	if err := a.check(); err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if s == nil || s.Environment != a.Environment {
		return 0, errors.New("configuration: cache environment differs")
	}
	var failures []error
	updated := 0
	for _, m := range s.Members {
		if err := ctx.Err(); err != nil {
			return updated, err
		}
		if m.Status != "available" || m.Raw == "" || m.TimeBasis != "observation" || m.ObservedAt.IsZero() || m.ObservedAt.After(a.now()) {
			continue
		}
		if m.verified != m.identity(s.Environment) || evidence.DigestString(m.Raw) != m.Digest {
			return updated, snapshot.ErrCorrupt
		}
		// A vendor conflict or failed parse leaves raw evidence for inspection,
		// but cannot replace a usable configuration. Multi-view exports have
		// independently parsed views even when no single policy is selectable.
		if !m.verified.parsed || m.Identity != "" || m.Source != cache.SourceCollected && m.Source != cache.SourceStored {
			continue
		}
		item := config.Backup{Device: m.verified.key, Text: m.Raw, At: m.ObservedAt, Source: "backup"}
		changed, err := archive.Import(ctx, a.storage().Configurations, item, preview)
		if err != nil {
			failures = append(failures, err)
		} else if changed {
			updated++
		}
	}
	return updated, errors.Join(failures...)
}

func (m *Member) bindProbes(ref *modelRef, obs *Observation, now time.Time) {
	obs.BindProbes(m.Device, m.Firewall, now)
	if m.Config != nil && m.Config.HAEnabled && !obs.HA.Valid() && obs.HAIssue == "" {
		obs.HAIssue = "unconfirmed_ha_role"
	}
	ref.HA, m.Evidence.HA = obs.HA, obs.HA
	ref.HAIssue, m.HAIssue = obs.HAIssue, obs.HAIssue
	ref.DNSIssue, m.DNSIssue = obs.DNSIssue, obs.DNSIssue
	if obs.DeviceDNS != nil {
		ref.DeviceDNS, m.DeviceDNS = obs.DeviceDNS, obs.DeviceDNS.Records
	}
}
