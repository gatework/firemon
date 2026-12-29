package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/firemon/internal/workflow"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/archive"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/deploy"
)

func TestEnvironmentPublicationAfterPhysicalWrite(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	at := time.Now().UTC().Add(-time.Hour)
	member := device.Device{ID: "edge", Name: "edge", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "hillstone", Labels: map[string]string{"view": "dc"}}
	profile := &bootstrap.Environment{Name: "lab", CacheDir: t.TempDir()}
	witness := func(text, id string, taken time.Time) archive.ReadResult {
		return archive.ReadResult{Text: text, Identity: cache.IdentityMatched, CollectionID: id, ObservedAt: taken}
	}
	a, err := archive.Open(profile.Storage().Configurations)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.ObserveVerified(ctx, member, "dc", cache.ModeLive, time.Hour, func(context.Context) (archive.ReadResult, error) {
		return witness("original", "before", at.Add(-time.Minute)), nil
	}); err != nil {
		t.Fatal(err)
	}
	writer := newEnvironmentPublication(profile, member)
	reader := newEnvironmentPublication(profile, member)
	if err := writer.Begin(ctx, at); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = writer.Close() })
	for _, mode := range []cache.Mode{cache.ModeLive, cache.ModeOffline} {
		if err := reader.BeforeRead(ctx, mode); !errors.Is(err, filestore.ErrPending) {
			t.Fatalf("read during write: %v", err)
		}
	}
	readback := "verified readback"
	observed := at.Add(time.Second)
	if err := writer.Publish(ctx, witness(readback, "apply", observed), deploy.Unconfirmed); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	a, err = archive.OpenExisting(filepath.Join(profile.CacheDir, "configurations"))
	if err != nil {
		t.Fatal(err)
	}
	obs, err := a.Observe(ctx, member, "dc", cache.ModeOffline, time.Hour, nil)
	if err != nil || obs.Text != readback || obs.Proof() == nil || obs.Proof().CollectionID != "apply" || obs.Proof().Identity != cache.IdentityMatched {
		t.Fatalf("readback missing from member's view: %q %v", obs.Text, err)
	}
	if phase, err := reader.CheckRead(ctx, obs, nil); phase != deploy.Unconfirmed || err != nil {
		t.Fatalf("persistence warning %q, %v", phase, err)
	}
	later := archive.Observation{RecordedAt: observed.Add(time.Second), Digest: evidence.DigestString("different bytes")}
	if phase, err := reader.CheckRead(ctx, later, nil); phase != "" || err != nil {
		t.Fatalf("attributed persistence of a previous configuration to new bytes: %q, %v", phase, err)
	}
	if _, err := reader.CheckRead(ctx, archive.Observation{RecordedAt: at}, nil); !errors.Is(err, filestore.ErrPending) {
		t.Fatal("released stale read that raced publication", err)
	}
	if _, err := a.Observe(ctx, member, "other", cache.ModeOffline, time.Hour, nil); !errors.Is(err, archive.ErrNotFound) {
		t.Fatal("published to another view", err)
	}

	// An import cannot displace a verified live head. A concurrent verified
	// observation may win but cannot settle the still-pending publication.
	began := at.Add(2 * time.Second)
	if err := writer.Begin(ctx, began); err != nil {
		t.Fatal(err)
	}
	competing := at.Add(time.Minute)
	if changed, err := archive.Import(ctx, filepath.Join(profile.CacheDir, "configurations"), config.Backup{Device: writer.Key(), Text: "from-file", At: competing}, false); err != nil || changed {
		t.Fatal("import displaced verified readback", err)
	}
	if _, err := a.ObserveVerified(ctx, member, "dc", cache.ModeLive, time.Hour, func(context.Context) (archive.ReadResult, error) {
		return witness("concurrent", "parallel", competing), nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := writer.Publish(ctx, witness(readback, "superseded", began.Add(time.Second)), deploy.Confirmed); err == nil {
		t.Fatal("claimed publication of superseded readback")
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	obs, err = a.Observe(ctx, member, "dc", cache.ModeOffline, time.Hour, nil)
	if err != nil || obs.Text != "concurrent" {
		t.Fatal("changed newer archive entry", err)
	}
	if err := reader.BeforeRead(ctx, cache.ModeOffline); !errors.Is(err, filestore.ErrPending) {
		t.Fatal("trusted newer import without observing device", err)
	}
	if err := reader.BeforeRead(ctx, cache.ModeLive); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reader.Close() }()
	if _, err := reader.CheckRead(ctx, obs, nil); !errors.Is(err, filestore.ErrPending) {
		t.Fatal("new cache timestamp cleared the marker", err)
	}
	current := witness("live after change", "recovered", competing.Add(time.Second))
	obs, err = a.ObserveSession(ctx, member, "dc", cache.ModeLive, time.Hour, func(context.Context) (archive.ReadResult, error) {
		return current, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if phase, err := reader.CheckRead(ctx, obs, nil); err != nil || phase != deploy.Unconfirmed {
		t.Fatalf("independent readback settled an unknown save: phase %q, %v", phase, err)
	}
	if err := reader.BeforeRead(ctx, cache.ModeOffline); err != nil {
		t.Fatal("verified collection did not restore queries", err)
	}
}

func TestInvalidEnvironmentRevision(t *testing.T) {
	t.Parallel()
	p := newEnvironmentPublication(&bootstrap.Environment{Name: "test", CacheDir: t.TempDir()}, device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.7")})
	if err := os.MkdirAll(filepath.Dir(p.Path()), 0o700); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	digest := evidence.DigestString("test")
	for _, marker := range []workflow.EnvironmentRevision{
		{Digest: digest, Persistence: deploy.Confirmed},
		{At: at, Persistence: deploy.Confirmed},
		{At: at, Digest: "bad", Persistence: deploy.Confirmed},
		{At: at, Digest: digest},
		{At: at, Digest: digest, Persistence: "invalid"},
	} {
		body, err := json.Marshal(marker)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p.Path(), body, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := p.BeforeRead(t.Context(), cache.ModeOffline); err == nil {
			t.Fatalf("trusted invalid marker %+v", marker)
		}
	}
}

func TestExplicitEnvironmentPublicationTarget(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, bootstrap.ConfigHome, "environments")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string]string{
		"lab.yml":    "inventory: roster.yml\n",
		"roster.yml": "devices:\n  - {id: edge, mgmt: 192.0.2.1, platform: hillstone, labels: {view: dc}}\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, path), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	o := &options{deps: &Deps{}}
	target := device.Device{Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "hillstone"}
	if p, err := o.publicationEnvironment(t.Context(), target, firemon.VendorHillstone, nil); p != nil || err != nil {
		t.Fatalf("unassociated device: %v, %v", p, err)
	}
	o.read.Environment = "lab"
	p, err := o.publicationEnvironment(t.Context(), target, firemon.VendorHillstone, nil)
	if err != nil || p.Name() != "lab" || p.Member().ID != "edge" || p.Member().Labels["view"] != "dc" {
		t.Fatalf("wrong environment member: %+v %v", p, err)
	}
	if _, err := o.publicationEnvironment(t.Context(), target, firemon.VendorPaloAlto, nil); err == nil {
		t.Fatal("associated wrong vendor")
	}
}

// A file import, including an import after a physical collection, must never
// upgrade the time or the bytes that can close an access ticket.
func TestOrderFollowsCollectedMemberBytes(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dev := device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "hillstone", Labels: map[string]string{"view": "dc"}}
	profile := &bootstrap.Environment{Name: "lab", CacheDir: t.TempDir()}
	source := newEnvironmentPublication(profile, dev)
	root := filepath.Join(profile.CacheDir, "configurations")
	a, err := archive.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../vendors/hillstone/testdata/basic.conf")
	if err != nil {
		t.Fatal(err)
	}
	o := &options{}
	m := memberCheck{Vendor: firemon.VendorHillstone, TimeZone: "UTC"}
	at := time.Now().UTC().Add(-time.Hour)
	collect := func(text string, when time.Time) filestore.Snapshot {
		t.Helper()
		obs, err := a.ObserveSession(ctx, dev, "dc", cache.ModeLive, time.Hour, func(context.Context) (archive.ReadResult, error) {
			return archive.ReadResult{Text: text, ObservedAt: when}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = source.CheckRead(ctx, obs, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := source.Close(); err != nil {
			t.Fatal(err)
		}
		s, err := (orderEvidence{}).environmentObservation(ctx, o, source, m.orderMember)
		if err != nil || s.Firewall == nil || !s.CollectedAt.Equal(when) || s.View != "dc" {
			t.Fatalf("observation at %v: %v", when, err)
		}
		return s
	}
	first := collect(string(raw), at)
	drift := collect(string(raw)+"\nhostname changed\n", at.Add(time.Minute))
	if first.Fingerprint == drift.Fingerprint {
		t.Fatal("did not observe drift")
	}
	if _, err := archive.Import(ctx, root, config.Backup{Device: source.Key(), Text: string(raw), At: at.Add(2 * time.Minute)}, false); err != nil {
		t.Fatal(err)
	}
	check, err := (orderEvidence{}).environmentObservation(ctx, o, source, m.orderMember)
	if err != nil || check.Fingerprint != drift.Fingerprint || !check.CollectedAt.Equal(drift.CollectedAt) {
		t.Fatalf("import replaced physical observation: %v", err)
	}
	_, err = a.ObserveSession(ctx, dev, "dc", cache.ModeLive, time.Hour, func(context.Context) (archive.ReadResult, error) {
		return archive.ReadResult{Text: string(raw), ObservedAt: at.Add(3 * time.Minute)}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = (orderEvidence{}).environmentObservation(ctx, o, source, m.orderMember); !errors.Is(err, filestore.ErrPending) {
		t.Fatalf("older marker masked newer physical read: %v", err)
	}
}

type publicationSession struct {
	deploy.Session
	member device.Device
	status cache.IdentityStatus
}

func (s publicationSession) Device() device.Device          { return s.member }
func (s publicationSession) Identity() cache.IdentityStatus { return s.status }
func (s publicationSession) Readback() (*firemon.Firewall, string, time.Time) {
	return nil, "simulated", time.Unix(1, 0)
}

func TestChangePublicationRejectsUnboundSessionsBeforeWriting(t *testing.T) {
	t.Parallel()
	member := device.Device{ID: "edge", Name: "edge", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "hillstone"}
	other := member
	other.ID = "another-device"
	for _, session := range []publicationSession{
		{member: member, status: cache.IdentityUnavailable},
		{member: member, status: cache.IdentityMismatch},
		{member: other, status: cache.IdentityMatched},
	} {
		p := changePublication{environment: newEnvironmentPublication(&bootstrap.Environment{Name: "lab"}, member)}
		open := p.bind(func(ctx context.Context, run func(context.Context, deploy.Session) error) (error, error) {
			return run(ctx, session), nil
		})
		opErr, closeErr := open(t.Context(), func(context.Context, deploy.Session) error {
			t.Fatal("opened writer without a matching inventory member and identity")
			return nil
		})
		if opErr == nil || closeErr != nil || p.readback.CollectionID != "" {
			t.Errorf("device %s, identity %s: op=%v, close=%v, published=%t", session.member.ID, session.status, opErr, closeErr, p.readback.CollectionID != "")
		}
	}
}
