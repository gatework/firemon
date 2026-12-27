package configuration

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/firemon/platform"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/snapshot"
)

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
	raw, err := snapshot.OpenSetAt(ctx, a.directory(), id)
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
		m.HAIssue, m.DNSIssue = ref.HAIssue, ref.DNSIssue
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
		if ref.DeviceDNS != nil && meta != nil && meta.ModelVersion == firemon.ModelVersion {
			m.DeviceDNS, err = ref.DeviceDNS.Bind(row.Device.Mgmt, m.Firewall)
			if err != nil {
				return snapshot.ErrCorrupt
			}
		}
	}
	s.append(m, ref.Issue)
	return nil
}

// The historical model cannot be replayed by this version. Rebuild the
// device from its raw bytes and archived parser inputs for current analysis.
func rebuildMember(ctx context.Context, st *store.Store, m *Member, ref modelRef) (modelRef, error) {
	target := Target{Device: m.Device, Topology: m.Topology, TimeZone: ref.TimeZone, PreferDeviceTimeZone: ref.TimeZoneFallback, Services: ref.Services}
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
	if cfg.Vendor != v || cfg.TimeZone != ref.TimeZone || cfg.TimeZoneFallback != ref.TimeZoneFallback {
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
