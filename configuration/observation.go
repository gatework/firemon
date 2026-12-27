package configuration

import (
	"context"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/archive"
	"github.com/gatework/netops/v2/store/backup"
)

// Observation joins the NetOps configuration receipt to optional probes on
// the same session. Receipt.Device identifies the physical member and view.
// Raw configuration text is never part of the JSON projection.
type Observation struct {
	archive.Observation
	TimeBasis string                  `json:"time_basis,omitempty"`
	HA        inventory.HAObservation `json:"ha_observation,omitzero"`
	HAIssue   string                  `json:"ha_issue,omitempty"`
	DeviceDNS *firemon.DeviceDNS      `json:"device_dns,omitempty"`
	DNSIssue  string                  `json:"device_dns_issue,omitempty"`
}

// Validate checks a fresh configuration observation before parsing or saving
// it. An unavailable optional probe never invalidates a successful read.
func (o *Observation) Validate(target device.Device, now time.Time) error {
	if !o.matches(target, now) || o.Cached || o.RefreshError != nil || o.TimeBasis != "observation" {
		return failure.New(failure.CodeUnconfirmed, "configuration: unverified configuration observation")
	}
	r := o.Receipt
	if r.Source != cache.SourceCollected || r.Failure != "" || r.CloseFailure != "" || r.StorageFailure != "" {
		return failure.New(failure.CodeUnconfirmed, "configuration: unsuccessful collection receipt")
	}
	return nil
}

// ValidateCached verifies the selected archived bytes independently of the
// outcome of a later refresh. It cannot qualify them for a new collection.
func (o *Observation) ValidateCached(target device.Device, now time.Time) error {
	if !o.matches(target, now) || !o.Cached || !o.Receipt.Stored {
		return failure.New(failure.CodeUnconfirmed, "configuration: invalid cached observation")
	}
	source := o.Receipt.Source
	if source == cache.SourceFallback && o.RefreshError == nil {
		return failure.New(failure.CodeUnconfirmed, "configuration: fallback without a failed refresh")
	}
	if source != cache.SourceStored && source != cache.SourceReused && source != cache.SourceFallback {
		return failure.New(failure.CodeUnconfirmed, "configuration: invalid cache source")
	}
	return nil
}

// Save persists only a successful fresh read of the selected physical view.
func (o *Observation) Save(ctx context.Context, st *store.Store, target device.Device, now time.Time) (backup.FileReceipt, error) {
	if err := o.Validate(target, now); err != nil {
		return backup.FileReceipt{}, err
	}
	row, err := backup.Save(ctx, st, target, []byte(o.Text), o.RecordedAt, cache.SourceCollected)
	if err != nil {
		return row, failure.Wrap(failure.CodeStorage, "configuration: save collected member", err)
	}
	row.SessionIdentity, row.CollectionID = o.session()
	return row, nil
}

// BindProbes drops contradictory or out-of-session evidence. Retain the
// machine-readable reason, never the probe response or error text.
func (o *Observation) BindProbes(target device.Device, fw *firemon.Firewall, now time.Time) {
	if o.HAIssue != "" || !o.HA.Valid() || o.HA.ObservedAt.Before(o.RecordedAt) || o.HA.ObservedAt.After(now) {
		if o.HAIssue == "" && o.HA != (inventory.HAObservation{}) {
			o.HAIssue = "unconfirmed_ha_role"
		}
		o.HA = inventory.HAObservation{}
	}
	if o.DeviceDNS == nil {
		return
	}
	records, err := o.DeviceDNS.Bind(target.Mgmt, fw)
	if err != nil || o.DNSIssue != "" {
		o.DeviceDNS = nil
		if o.DNSIssue == "" {
			o.DNSIssue = "unbound"
		}
		return
	}
	for _, record := range records {
		if record.ObservedAt.Before(o.RecordedAt) || record.ObservedAt.After(now) {
			o.DeviceDNS, o.DNSIssue = nil, "invalid_observation_time"
			return
		}
	}
	dns := *o.DeviceDNS
	dns.Records = records
	o.DeviceDNS = &dns
}

func (o *Observation) matches(target device.Device, now time.Time) bool {
	if o == nil || o.Receipt == nil || target.Validate() != nil || target.Platform == "" || o.Receipt.DeviceKey() != cache.DeviceKey(target, target.Labels["view"]) {
		return false
	}
	if o.RecordedAt.IsZero() || o.RecordedAt.After(now) || len(o.Text) > archive.MaxConfig || strings.TrimSpace(o.Text) == "" || !utf8.ValidString(o.Text) || evidence.DigestString(o.Text) != o.Digest {
		return false
	}
	found := false
	for _, dim := range o.Receipt.Dimensions {
		if dim.Dimension != "configuration" {
			continue
		}
		if found || dim.Status != evidence.StatusComplete || dim.Source != o.Receipt.Source || !dim.ObservedAt.Equal(o.RecordedAt) {
			return false
		}
		if !o.matchesProof(dim) {
			return false
		}
		found = true
	}
	return found
}

// Legacy and standalone readers can omit session identity entirely. Once
// supplied, a proof must agree at every level of the running-config receipt.
func (o *Observation) matchesProof(dim cache.DimensionReceipt) bool {
	if dim.Identity != o.Receipt.Identity {
		return false
	}
	if len(dim.Commands) == 0 {
		return dim.Identity == ""
	}
	if !dim.MatchesCommand("running-config") {
		return false
	}
	cmd := dim.Commands[0]
	if cmd.Digest != o.Digest || cmd.Failure != "" || cmd.Identity != dim.Identity {
		return false
	}
	return cmd.Identity == "" && cmd.CollectionID == "" || cmd.Identity == cache.IdentityMatched && cmd.CollectionID != ""
}

func (o *Observation) session() (cache.IdentityStatus, string) {
	if proof := o.Proof(); proof != nil {
		return proof.Identity, proof.CollectionID
	}
	return "", ""
}

func (o *Observation) confirms(d device.Device, r backup.Record, now time.Time) bool {
	if !o.RecordedAt.Equal(r.CapturedAt) || o.Validate(d, now) != nil {
		return false
	}
	identity, id := o.session()
	return identity == r.SessionIdentity && id == r.CollectionID
}
