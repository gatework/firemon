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
	"github.com/gatework/netops/config"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/archive"
	"github.com/gatework/netops/store/backup"
	"github.com/gatework/netops/store/disk"
	"github.com/gatework/netops/store/snapshot"
)

// ImportRequest identifies a backup directory and its expected physical scope.
// An empty roster discovers supported firewalls in the backup. DryRun verifies
// and computes the same ID without writing files.
type ImportRequest struct {
	Directory string
	Scope     Scope
	DryRun    bool
}

// Import verifies the backup, preserves missing or conflicting members and
// publishes a content-addressed set. Per-member evidence gaps are returned on
// the set. A storage, integrity or cancellation error prevents a new publication.
func (a Archive) Import(ctx context.Context, req ImportRequest) (*SnapshotSet, error) {
	return a.importDirectory(ctx, req, "import")
}

type importBatch struct {
	set      SnapshotSet
	manifest manifest
	staging  *store.Store
	configs  *store.Store
	receipts []backup.FileReceipt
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
		set: SnapshotSet{Environment: a.Environment, Origin: origin, ModelVersion: firemon.ModelVersion, Topology: yamlfile.File{IgnoreOwnershipRoutes: scope.IgnoreOwnershipRoutes, ExcludeRouteOwnership: scope.ExcludeRouteOwnership}},
		manifest: manifest{Manifest: snapshot.Manifest{Schema: snapshot.Schema, Environment: a.Environment, Kind: "configuration"}, Interpretation: &interpretation{
			Version: 1, ModelVersion: firemon.ModelVersion, Origin: origin, IgnoreOwnershipRoutes: scope.IgnoreOwnershipRoutes, ExcludeRouteOwnership: scope.ExcludeRouteOwnership}},
	}
	if origin == "import" {
		b.set.ImportedAt = a.now()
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
	row := snapshot.Member{Device: t.Device, Status: string(r.Status), Reason: r.Reason}
	switch {
	case !r.Host.IsValid():
		row.Status, row.Reason = "missing", "not_in_source"
	case !r.Matches(t.Device):
		row.Status, row.Reason = "identity_conflict", "identity_conflict"
	}
	raw, r, err := readImportSource(ctx, verify, &row, t.Device.Mgmt, r, b.set.Origin == "collect")
	if err != nil {
		return err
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
		if b.set.Origin == "collect" && t.HA.Valid() && !t.HA.ObservedAt.Before(row.ObservedAt) {
			ref.HA, m.Evidence.HA = t.HA, t.HA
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
	b.manifest.Members = append(b.manifest.Members, row)
	b.manifest.Interpretation.Members = append(b.manifest.Interpretation.Members, ref)
	b.set.append(m, ref.Issue)
	b.receipts = append(b.receipts, receipt)
	return nil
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
		} else if collected && (r.TimeBasis != "observation" || r.Source != "collected" || r.Digest == "" || r.CapturedAt.IsZero()) {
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
	if issue == "" && m.Status != "available" {
		issue = cmp.Or(m.Reason, m.Status)
	}
	if issue != "" {
		s.Gaps = append(s.Gaps, Gap{ClusterID: m.Topology.Membership().ClusterName(), Member: m.Device.ID, Reason: issue})
	}
	s.Members = append(s.Members, m)
	s.Topology.Firewalls = append(s.Topology.Firewalls, m.Topology)
}

func (s *SnapshotSet) bindEvidence() {
	for i := range s.Members {
		m := &s.Members[i]
		m.Evidence = inventory.Evidence{Source: "snapshot", SnapshotID: s.ID, ImportedAt: s.ImportedAt, HA: m.Evidence.HA}
		if m.TimeBasis == "observation" {
			m.Evidence.CollectedAt = m.ObservedAt
		}
		if m.Firewall != nil {
			m.Evidence.Fingerprint = m.Firewall.Fingerprint()
		}
	}
}

// OpenSnapshotSet reads only immutable evidence from this environment. Older
// NetOps sets retain their device evidence and an explicit historical-context
// gap. A digest mismatch is an integrity error, never a substitute from cache.
func (a Archive) OpenSnapshotSet(ctx context.Context, id string) (*SnapshotSet, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := a.check(); err != nil {
		return nil, err
	}
	raw, err := snapshot.OpenSet(ctx, a.CacheDir, id)
	if err != nil {
		return nil, err
	}
	if raw.Manifest.Environment != a.Environment || raw.Manifest.Kind != "configuration" {
		return nil, errors.New("configuration: snapshot environment or kind differs")
	}
	st, err := store.OpenExisting(filepath.Dir(raw.ConfigDir()))
	if err != nil {
		return nil, err
	}
	body, err := st.Read(ctx, "manifest.json", 64<<20)
	if err != nil {
		return nil, err
	}
	if string(evidence.DigestOf(body)) != id {
		return nil, snapshot.ErrCorrupt
	}
	var doc manifest
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, snapshot.ErrCorrupt
	}
	s := &SnapshotSet{ID: id, Environment: a.Environment, Origin: "legacy", Skipped: doc.Skipped}
	if err := s.restoreContext(ctx, st, doc); err != nil {
		return nil, err
	}
	for i, row := range doc.Members {
		if err := s.restoreMember(ctx, st, raw, doc.Interpretation, row, i); err != nil {
			return nil, err
		}
	}
	s.bindEvidence()
	if err := s.inventory(); err != nil {
		return nil, err
	}
	return s, ctx.Err()
}

func (s *SnapshotSet) restoreContext(ctx context.Context, st *store.Store, doc manifest) error {
	meta := doc.Interpretation
	if meta == nil {
		s.Gaps = append(s.Gaps, Gap{Reason: "historical_context_unavailable"})
	} else {
		if meta.Version != 1 || len(meta.Members) != len(doc.Members) || meta.Origin != "import" && meta.Origin != "collect" {
			return snapshot.ErrCorrupt
		}
		s.Origin, s.ModelVersion = meta.Origin, meta.ModelVersion
		if meta.ModelVersion != firemon.ModelVersion {
			s.Gaps = append(s.Gaps, Gap{Reason: "historical_model_version_unavailable"})
		}
		if meta.ScopeDiscovered {
			s.Gaps = append(s.Gaps, Gap{Reason: "expected_roster_unavailable"})
		}
		s.Topology.IgnoreOwnershipRoutes, s.Topology.ExcludeRouteOwnership = meta.IgnoreOwnershipRoutes, meta.ExcludeRouteOwnership
		if s.Origin == "import" {
			var receipt importReceipt
			if err := st.ReadJSON(ctx, "import.json", 4096, &receipt); err != nil {
				return err
			}
			if receipt.ID != s.ID || receipt.At.IsZero() {
				return snapshot.ErrCorrupt
			}
			s.ImportedAt = receipt.At
		}
	}
	return nil
}

func (s *SnapshotSet) restoreMember(ctx context.Context, st *store.Store, raw *snapshot.Set, meta *interpretation, row snapshot.Member, i int) error {
	var err error
	m := Member{Member: row, Topology: yamlfile.Firewall{Name: row.Device.ID, Host: row.Device.Mgmt.String()}}
	var ref modelRef
	if meta != nil {
		ref = meta.Members[i]
		if ref.DeviceID != row.Device.ID {
			return snapshot.ErrCorrupt
		}
		m.Topology = ref.Topology
		m.TopologyDeclared = ref.TopologyDeclared
		if ref.HA.Valid() && row.Status == "available" && row.TimeBasis == "observation" && !ref.HA.ObservedAt.Before(row.ObservedAt) {
			m.Evidence.HA = ref.HA
		}
	}
	if row.Status == "available" {
		m.Raw, _, err = raw.ReadConfig(ctx, row.Device.Mgmt)
		if err != nil {
			return err
		}
		switch {
		case meta == nil:
			ref, err = buildModel(ctx, &m, Target{Device: row.Device, Topology: m.Topology})
		case meta.ModelVersion != firemon.ModelVersion:
			ref, err = rebuildMember(ctx, st, &m, ref)
		case len(ref.Views) > 0:
			err = restoreViews(ctx, st, &m, ref)
		case ref.Issue != "":
		default:
			err = loadModel(ctx, st, &m, ref)
		}
		if err != nil {
			return err
		}
	}
	s.append(m, ref.Issue)
	return nil
}

// The historical model cannot be replayed by this version. Rebuild the
// device from its raw bytes and archived parser inputs for current analysis.
func rebuildMember(ctx context.Context, st *store.Store, m *Member, ref modelRef) (modelRef, error) {
	target := Target{Device: m.Device, Topology: m.Topology, TimeZone: ref.TimeZone, Services: ref.Services}
	digest := ref.Digest
	if digest == "" && len(ref.Views) > 0 {
		// All views were parsed with the same per-device service book.
		digest = ref.Views[0].Digest
	}
	if digest != "" {
		body, err := readArchivedModel(ctx, st, digest)
		if err != nil {
			return ref, err
		}
		zone, book, err := filestore.DecodeParserInputs(body)
		if err != nil {
			return ref, err
		}
		target.TimeZone, target.Services = cmp.Or(target.TimeZone, zone), book.With(ref.Services)
	}
	rebuilt, err := buildModel(ctx, m, target)
	m.Platform.ServiceOverrides = ref.Services
	return rebuilt, err
}

func restoreViews(ctx context.Context, st *store.Store, m *Member, ref modelRef) error {
	for _, vr := range ref.Views {
		cfg, readErr := restoreModel(ctx, st, m, ref, vr.Digest)
		if readErr != nil {
			return readErr
		}
		if cfg.VirtualSystem != vr.VirtualSystem {
			return snapshot.ErrCorrupt
		}
		m.Views = append(m.Views, cfg)
	}
	return nil
}

func loadModel(ctx context.Context, st *store.Store, m *Member, ref modelRef) error {
	cfg, err := restoreModel(ctx, st, m, ref, ref.Digest)
	if err != nil {
		return err
	}
	m.Firewall, err = firemon.Compile(cfg)
	if err != nil {
		return err
	}
	if m.Firewall.Fingerprint() != ref.Fingerprint {
		return snapshot.ErrCorrupt
	}
	m.Config, m.Views = cfg, []*firemon.Config{cfg}
	return ctx.Err()
}

func readArchivedModel(ctx context.Context, st *store.Store, digest string) ([]byte, error) {
	if !evidence.Digest(digest).Valid() {
		return nil, snapshot.ErrCorrupt
	}
	body, err := st.Read(ctx, "models/"+digest+".json", 256<<20)
	if err != nil {
		return nil, err
	}
	if string(evidence.DigestOf(body)) != digest {
		return nil, snapshot.ErrCorrupt
	}
	return body, nil
}

func restoreModel(ctx context.Context, st *store.Store, m *Member, ref modelRef, digest string) (*firemon.Config, error) {
	body, err := readArchivedModel(ctx, st, digest)
	if err != nil {
		return nil, err
	}
	cfg, book, err := filestore.DecodeModel(body)
	if err != nil {
		return nil, err
	}
	v, err := vendorOf(m.Device)
	if err != nil {
		return nil, err
	}
	if cfg.Vendor != v || cfg.TimeZone != ref.TimeZone {
		return nil, snapshot.ErrCorrupt
	}
	if !m.Platform.Vendor.Valid() {
		m.Platform, err = platform.For(v, platform.Options{Location: cfg.Location, Services: book})
		if err != nil {
			return nil, err
		}
		m.Platform.Services, m.Platform.ServiceOverrides = book, ref.Services
	}
	return cfg, ctx.Err()
}

// UpdateCache merges the pinned raw configurations by their recorded time,
// preserving newer observations already held by the shared NetOps live cache.
func (a Archive) UpdateCache(ctx context.Context, s *SnapshotSet, preview bool) (int, error) {
	if s == nil || s.Environment != a.Environment {
		return 0, errors.New("configuration: cache environment differs")
	}
	var failures []error
	updated := 0
	for _, m := range s.Members {
		if err := ctx.Err(); err != nil {
			return updated, err
		}
		if m.Status != "available" || m.Raw == "" {
			continue
		}
		if evidence.DigestString(m.Raw) != m.Digest {
			return updated, snapshot.ErrCorrupt
		}
		item := config.Backup{Device: store.DeviceKey(m.Device, m.Device.Labels["view"]), Text: m.Raw, At: m.ObservedAt, Source: "backup"}
		changed, err := archive.Import(ctx, filepath.Join(a.CacheDir, "configurations"), item, preview)
		if err != nil {
			failures = append(failures, err)
		} else if changed {
			updated++
		}
	}
	return updated, errors.Join(failures...)
}
