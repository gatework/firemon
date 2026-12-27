package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/archive"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/configuration"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/platform"
)

type dnsReader struct {
	collectReadFunc
	table string
}

func (r dnsReader) ReadWithEvidence(ctx context.Context, d device.Device, _ string, _ func(string, string) firemon.HARole, withDNS bool) (archive.Observation, netconnector.SessionEvidence, error) {
	obs, err := r.Read(ctx, d, cache.ModeLive)
	var probes netconnector.SessionEvidence
	if withDNS {
		probes.DNS = netconnector.DNSCapture{Started: obs.RecordedAt, Received: obs.RecordedAt.Add(time.Second), Text: r.table}
	}
	return obs, probes, err
}

func TestCollectionBindsOptionalDNSIntoSnapshot(t *testing.T) {
	t.Parallel()
	const raw = "set address api fqdn api.example.test\nset rulebase security rules allow destination api\nset rulebase security rules allow action allow\n"
	const table = `FQDN Table : Request time 2027-01-01 00:00:00
--------------------------------------------------------------------------------
IP Address     Remaining TTL     Secs Since Refreshed
--------------------------------------------------------------------------------
VSYS : vsys1 (using mgmt-obj dnsproxy object)
api.example.test (Objectname api):
    172.16.0.10 17 15
`
	for _, tc := range []struct {
		name   string
		enable bool
		text   string
		want   int
		issue  string
	}{
		{"explicit", true, table, 1, ""},
		{"ordinary", false, table, 0, ""},
		{"no expiry", true, "api.example.test 172.16.0.10", 0, "incomplete_or_missing_ttl"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out, diag bytes.Buffer
			o, cmd, devices := collectionFixture(t.Context(), t, &out, &diag)
			o.json, o.deviceDNS = true, tc.enable
			d := devices[0]
			d.Platform = "palo_alto"
			at := time.Now().UTC().Add(-2 * time.Second)
			reader := dnsReader{table: tc.text, collectReadFunc: func(_ context.Context, d device.Device, _ cache.Mode) (archive.Observation, error) {
				return liveConfig(d, at, raw), nil
			}}
			if err := o.collectBatch(cmd, reader, []device.Device{d}); err != nil {
				t.Fatalf("collect: %v %s", err, diag.String())
			}
			var doc struct {
				Result struct {
					ID string `json:"snapshot_id"`
				}
				Freshness []readEvidence
			}
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil || len(doc.Freshness) != 1 || doc.Freshness[0].DNSIssue != tc.issue {
				t.Fatalf("receipt: %v %s %s", err, out.String(), diag.String())
			}
			set, err := (configuration.Archive{CacheDir: o.profile.CacheDir, Environment: o.profile.Name}).OpenSnapshotSet(t.Context(), doc.Result.ID)
			if err != nil {
				t.Fatal(err)
			}
			m := set.Members[0]
			if m.Raw != raw || len(m.DeviceDNS) != tc.want {
				t.Fatalf("archive config or DNS mismatch: %+v %s", m.DeviceDNS, diag.String())
			}
			if tc.want > 0 {
				rec := m.DeviceDNS[0]
				if !rec.ObservedAt.Equal(at.Add(time.Second)) || !rec.ExpiresAt.Equal(at.Add(17*time.Second)) {
					t.Fatal(rec)
				}
				loaded, _, err := readFixedMember(t.Context(), d.Mgmt, &m)
				if err != nil || len(loaded.DeviceDNS) != 1 {
					t.Fatalf("lost evidence: %v", err)
				}
			}
		})
	}
}

func TestPublishRollsBackOnlyNewFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stage := t.TempDir()
	for _, p := range []string{filepath.Join(stage, "first.json"), filepath.Join(stage, "last.order"), filepath.Join(dir, "last.order")} {
		if err := os.WriteFile(p, []byte(p), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := publishFiles(t.Context(), dir, stage); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 || files[0].Name() != "last.order" {
		t.Fatalf("partial results: %v %v", files, err)
	}
	p := filepath.Join(dir, "last.order")
	if b, err := os.ReadFile(p); err != nil || string(b) != p {
		t.Fatalf("replaced earlier approval: %v", err)
	}
}

func TestEnvironmentDNSBoundToObservation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	profile := &bootstrap.Environment{Name: "lab", CacheDir: t.TempDir()}
	d := device.Device{ID: "edge", Platform: "palo_alto", Mgmt: netip.MustParseAddr("192.0.2.2")}
	p, err := platform.For(firemon.VendorPaloAlto, platform.Options{})
	if err != nil {
		t.Fatal(err)
	}
	const text = "set address api fqdn api.example.test\n"
	cfg, err := p.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := workflow.FromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	a, err := archive.Open(filepath.Join(profile.CacheDir, "configurations"))
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-time.Minute)
	obs, err := a.ObserveSession(ctx, d, "", cache.ModeLive, time.Hour, func(context.Context) (archive.ReadResult, error) {
		return archive.ReadResult{Text: text, ObservedAt: at}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	writer := newEnvironmentPublication(profile, d)
	writer.DNS = &firemon.DeviceDNS{ManagementIP: d.Mgmt, Fingerprint: loaded.Firewall.Fingerprint(), Records: []firemon.DeviceDNSRecord{{
		Name: "api.example.test", Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.17")}, ObservedAt: at, ExpiresAt: at.Add(time.Hour),
	}}}
	if _, err := writer.CheckRead(ctx, obs, nil); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	cached, err := a.Observe(ctx, d, "", cache.ModeOffline, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	reader := newEnvironmentPublication(profile, d)
	row := readEvidence{Observation: configuration.Observation{Observation: cached}}
	if err := reader.restoreDeviceDNS(ctx, &row, &loaded); err != nil || len(loaded.DeviceDNS) != 1 {
		t.Fatalf("lost cache: %v %v", err, loaded.DeviceDNS)
	}
	later := readEvidence{Observation: configuration.Observation{Observation: cached}}
	later.RecordedAt = later.RecordedAt.Add(time.Second)
	loaded.DeviceDNS = nil
	if err := reader.restoreDeviceDNS(ctx, &later, &loaded); err != nil || len(loaded.DeviceDNS) != 0 {
		t.Fatalf("reused earlier observation: %v", err)
	}
	if err := os.WriteFile(reader.Path()+".dns", []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := reader.restoreDeviceDNS(ctx, &row, &loaded); err == nil {
		t.Fatal("accepted altered observation")
	}
}
