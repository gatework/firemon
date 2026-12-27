package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"

	v "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

// A policy table can be configured under several inventory aliases. Cloud
// Firewall uses a shared control plane, even when asset regions differ.
// VPC accepts both "" and "both" for the same bidirectional ACL group.
func cloudTableRevision(t v.Target) string {
	t.ID, t.Region = "", ""
	if t.Boundary == "vpc" {
		t.Direction = ""
	}
	key, _ := json.Marshal(t)
	return "cloud/revisions/tables/" + string(evidence.DigestOf(key))
}

func cloudBookRevision(account string) string {
	return "cloud/revisions/books/" + string(evidence.DigestString(account))
}

type cloudRevision struct {
	Approval   string    `json:"approval"`
	ObservedAt time.Time `json:"observed_at"`
}

// A snapshot is current only within the table and shared-book revisions
// that published it. Time alone cannot invalidate a future-dated import.
func currentCloudRevision(ctx context.Context, files *store.Store, t v.Target) (string, time.Time, error) {
	var since time.Time
	var revisions [2]cloudRevision
	for index, key := range []string{cloudTableRevision(t), cloudBookRevision(t.AccountID)} {
		var r cloudRevision
		if err := files.ReadJSON(ctx, key, 4096, &r); errors.Is(err, store.ErrNotFound) {
			continue
		} else if err != nil {
			return "", time.Time{}, err
		}
		if !evidence.Digest(r.Approval).Valid() || r.ObservedAt.IsZero() {
			return "", time.Time{}, fmt.Errorf("cloud snapshot: invalid revision for %s", t.ID)
		}
		revisions[index] = r
		if r.ObservedAt.After(since) {
			since = r.ObservedAt
		}
	}
	if since.IsZero() {
		return "", since, nil
	}
	data, err := json.Marshal(revisions)
	if err != nil {
		return "", since, err
	}
	return string(evidence.DigestOf(data)), since, nil
}

// Advance before publishing the confirmed observation and releasing the
// pending marker. Re-verifying an old receipt must not stale fresh aliases.
func (r *cloudRun) advanceRevision(ctx context.Context, at time.Time, drift bool) error {
	pending, err := readCloudPending(ctx, r.files, r.marker)
	if err != nil || (!drift && pending != r.order.Digest) {
		return err
	}
	if at.IsZero() {
		// Bad provider timestamps must never poison the revision file. Use the
		// local invalidation instant only, never as proof of a successful read.
		at = time.Now().UTC()
	}
	t := r.order.Baseline.Target
	key := cloudTableRevision(t)
	if drift || slices.ContainsFunc(r.script.Operations, func(op v.Operation) bool { return op.Kind == "book" }) {
		// A pre-dispatch mismatch may involve account-wide objects.
		key = cloudBookRevision(t.AccountID)
	}
	_, err = r.files.WriteJSON(ctx, key, cloudRevision{Approval: r.order.Digest, ObservedAt: at})
	return err
}
