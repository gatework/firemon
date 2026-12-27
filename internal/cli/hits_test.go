package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	ncli "github.com/gatework/netops/v2/cli"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/hits"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/term"
)

func TestHitCollectionUsesArchivedParserInputs(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../vendors/hillstone/testdata/basic.conf")
	if err != nil {
		t.Fatal(err)
	}
	book, err := firemon.ParseServiceBook([]byte(`{"HTTPS":["tcp/443","tcp/8443"]}`))
	if err != nil {
		t.Fatal(err)
	}
	archived, err := platformFor(firemon.VendorHillstone, "Asia/Shanghai", book)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := func(p bootstrap.Platform) string {
		t.Helper()
		cfg, err := p.ParseContext(t.Context(), string(raw))
		if err != nil {
			t.Fatal(err)
		}
		fw, err := firemon.Compile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return fw.Fingerprint()
	}
	baseline := filestore.Snapshot{Vendor: archived.Vendor, TimeZone: "Asia/Shanghai", ServiceBook: archived.Services}
	o := options{vendor: "hillstone", timezone: "UTC", timezoneDefault: true}
	live, err := o.hitPlatform(baseline)
	if err != nil {
		t.Fatal(err)
	}
	if fingerprint(live) != fingerprint(archived) {
		t.Fatal("same running configuration received different live and archived fingerprints")
	}
}

func TestCounterExportRetainsUnconfirmedRows(t *testing.T) {
	t.Parallel()
	p, err := platformFor(firemon.VendorHillstone, "UTC", nil)
	if err != nil {
		t.Fatal(err)
	}
	f := cache.Freshness{Device: device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.10")}, Receipt: &cache.Receipt{Source: cache.SourceCollected}, Failure: failure.CodeClosed}
	output := capture.Output{Command: p.HitCountCommand, Raw: "rule id 1 hit count 7", RecordedAt: time.Now().UTC()}
	var out bytes.Buffer
	o := options{deps: &Deps{Getenv: func(string) string { return "" }, Stdout: &out}}
	root := o.root(t.Context())
	ncli.Configure(root)
	bindResultSchemas(root)
	root.SetOut(&out)
	cmd, rest, err := root.Find([]string{"hits", "collect"})
	if err != nil || len(rest) != 0 || cmd.CommandPath() != "firemon hits collect" {
		t.Fatal(cmd, rest, err)
	}
	o.json = true
	emit := func(readErr error, code int) error {
		sink := term.NewCommandOutput(&out)
		cmd.SetOut(sink)
		err := o.reportCounterEvidence(cmd, p, output, f, readErr, false)
		sink.Finish(&code)
		cmd.SetOut(&out)
		return err
	}
	closeErr := failure.New(failure.CodeClosed, "close")
	if err := emit(closeErr, term.ExitError); !errors.Is(err, closeErr) {
		t.Fatal(err)
	}
	var doc struct {
		Schema    string
		Operation string
		Status    string
		Version   int               `json:"result_version"`
		Evidence  []cache.Freshness `json:"evidence"`
		Result    struct {
			Counters    []hits.Counter
			Unconfirmed bool
		}
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Schema != term.OperationSchema ||
		doc.Operation != "firemon.hits.collect" || doc.Version != 2 || doc.Status != "partial" ||
		len(doc.Evidence) != 1 || doc.Evidence[0].Device.ID != "edge" || doc.Evidence[0].Failure != failure.CodeClosed ||
		doc.Evidence[0].Receipt == nil || doc.Evidence[0].Receipt.Source != cache.SourceCollected || !doc.Result.Unconfirmed ||
		len(doc.Result.Counters) != 1 || doc.Result.Counters[0].Hits != 7 {
		t.Fatalf("lost diagnostic counters: %s %v", out.Bytes(), err)
	}
	if _, err := hits.Decode(&out, time.Time{}, time.Time{}); !errors.Is(err, hits.ErrFormat) {
		t.Fatalf("failed counter export was importable: %v", err)
	}
	f.Failure = ""
	f.Receipt.Device = f.Device
	f.Receipt.Dimensions = []cache.DimensionReceipt{{Dimension: "policy_hits", Source: cache.SourceCollected, Status: evidence.StatusComplete, ObservedAt: output.RecordedAt,
		Commands: []cache.CommandReceipt{{Command: output.Command, Source: cache.SourceCollected, ObservedAt: output.RecordedAt}},
	}}
	out.Reset()
	if err := emit(nil, term.ExitOK); err != nil {
		t.Fatal(err)
	}
	export := out.String()
	snap, err := hits.Decode(strings.NewReader(export), time.Time{}, time.Time{})
	if err != nil || snap.Firewall != "edge" || !snap.Taken.Equal(output.RecordedAt) || len(snap.Counters) != 1 {
		t.Fatalf("confirmed collection did not round-trip: %+v %v", snap, err)
	}
	for _, tc := range []struct{ name, old, replacement string }{
		{"member", `"edge"`, `"other"`},
		{"dimension", `"policy_hits"`, `"routes"`},
		{"receipt", `"complete"`, `"partial"`},
		{"operation", "firemon.hits.collect", "firemon.health"},
		{"version", `"result_version":2`, `"result_version":3`},
		{"status", `"status":"ok"`, `"status":"partial"`},
		{"schema", term.OperationSchema, "firemon.hits.collect.v2"},
		{"evidence", `"evidence"`, `"no_evidence"`},
		{"request", `"request_id"`, `"no_request_id"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			received := strings.Replace(export, tc.old, tc.replacement, 1)
			if received == export || !json.Valid([]byte(received)) {
				t.Fatal("counter fixture mutation did not produce a different JSON document")
			}
			if _, err := hits.Decode(strings.NewReader(received), time.Time{}, time.Time{}); !errors.Is(err, hits.ErrFormat) {
				t.Fatalf("accepted foreign or incomplete evidence: %v", err)
			}
		})
	}
	o.json = false
	out.Reset()
	if err := o.reportCounterEvidence(cmd, p, output, f, closeErr, true); !errors.Is(err, closeErr) ||
		!strings.HasPrefix(out.String(), "本次采集未获确认，以下计数仅供诊断。") || !strings.Contains(out.String(), "有命中 1 条") {
		t.Fatalf("unconfirmed text evidence: %s %v", out.String(), err)
	}
}

func TestCounterImportChecksVirtualSystem(t *testing.T) {
	t.Parallel()
	cfg := &firemon.Config{Vendor: firemon.VendorPaloAlto, VirtualSystem: "vsys2"}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	archive := filestore.Snapshot{Device: "edge", Config: cfg, Vendor: cfg.Vendor, Fingerprint: fw.Fingerprint()}
	member := inventory.Device{Name: archive.Device}
	target := fleetCluster{Firewall: fw, Devices: []inventory.Device{member}}
	imported := hits.Snapshot{VirtualSystem: new(string), Firewall: member.Name, Taken: time.Now().UTC()}
	if _, err := archive.BindHits(imported); !errors.Is(err, filestore.ErrChanged) {
		t.Fatalf("bound default counters to vsys2: %v", err)
	}
	if _, err := importedCounters([]fleetCluster{target}, map[string]hitOwner{member.Name: {}}, imported, imported.Taken); err == nil || !strings.Contains(err.Error(), "vsys2") {
		t.Fatalf("wrong virtual system accepted: %v", err)
	}
}
