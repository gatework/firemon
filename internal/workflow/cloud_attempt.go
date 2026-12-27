package workflow

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/journal"
)

// ErrCloudVerificationSource identifies an operand that does not name a
// provider write or a pre-execution-ID cloud receipt.
var ErrCloudVerificationSource = errors.New("cloud verification requires the original apply execution ID")

func cloudAttemptPath(id string) string { return "cloud/attempts/" + id + "/result.json" }

func recordCloudAttempt(ctx context.Context, files *store.Store, order CloudOrder, source string, run func(string) (CloudResult, error)) (result CloudResult, err error) {
	at, err := journal.StartAttempt(ctx, filepath.Join(files.Root(), "cloud"), order.Digest)
	if err != nil {
		return CloudResult{}, err
	}
	defer func() { err = errors.Join(err, at.Close()) }()
	operation := "apply"
	if source != "" {
		operation = "verify"
	}
	r := CloudResult{ID: at.ID, Source: source, Operation: operation, Digest: order.Digest, Action: cloudAction(order), Status: "running", ControlPlane: "pending", DataPlane: "pending"}
	path := cloudAttemptPath(at.ID)
	if _, err := files.WriteJSON(ctx, path, r); err != nil {
		return r, err
	}
	actual, runErr := run(at.ID)
	if !actual.StartedAt.IsZero() {
		actual.Origin = actual.ID
		if actual.Origin == "" {
			actual.Origin = order.Digest // v0.17 identified the original write by its approval.
		}
		actual.ID, actual.Source, actual.Operation = r.ID, source, operation
		r = actual
	} else {
		r.Status = "not_sent"
	}
	r.Failure = failure.Primary(runErr)
	save, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, err = files.WriteJSON(save, path, r)
	return r, errors.Join(runErr, err)
}

// ShowCloudAttempt reads the immutable result of one cloud invocation. Missing
// cloud IDs pass through so the caller can resolve physical-device executions.
func ShowCloudAttempt(ctx context.Context, root, id string) (CloudResult, bool, error) {
	r, found, err := readCloudAttempt(ctx, root, id)
	if err != nil || !found {
		return r, found, err
	}
	if r.Status == "running" {
		r.Status = "incomplete"
		// The process can die after recording the dispatch or receiving provider
		// evidence but before publishing the invocation's final result.
		if r.Operation == "apply" {
			current, err := CloudHistory(ctx, root, r.Digest, "")
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return r, true, err
			}
			if current.ID == id {
				// A later verification may have refreshed the plan-wide evidence.
				// Recover only the dispatch binding for this interrupted attempt.
				r.Origin = id
			}
		}
	}
	return r, true, nil
}

// readCloudAttempt loads only the invocation journal. A proof comparing it
// with the plan-wide history must not recover one from the other.
func readCloudAttempt(ctx context.Context, root, id string) (result CloudResult, found bool, err error) {
	var r CloudResult
	at, err := journal.OpenAttempt(ctx, filepath.Join(root, "cloud"), id)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, journal.ErrNotFound) {
		return r, false, nil
	}
	if err != nil {
		return r, true, err
	}
	defer func() { err = errors.Join(err, at.Close()) }()
	files, err := store.OpenExisting(root)
	if err != nil {
		return r, true, err
	}
	if err := files.ReadJSON(ctx, cloudAttemptPath(id), cloudFileLimit, &r); err != nil {
		if errors.Is(err, store.ErrNotFound) && evidence.Digest(at.Plan).Valid() {
			return CloudResult{ID: id, Digest: at.Plan, Status: "incomplete", ControlPlane: "pending", DataPlane: "pending"}, true, nil
		}
		return r, true, err
	}
	if !evidence.Digest(at.Plan).Valid() || r.ID != at.ID || r.Digest != at.Plan || (r.Operation != "apply" && r.Operation != "verify") ||
		(r.Operation == "apply") != (r.Source == "") {
		return CloudResult{}, true, errors.New("cloud receipt: execution binding mismatch")
	}
	return r, true, nil
}

// CloudVerificationSource resolves an apply execution before opening the SDK.
// A historical approval digest is accepted only when its recorded provider
// write predates execution IDs. Reading an approval never creates an attempt.
func CloudVerificationSource(ctx context.Context, root, ref string) (CloudResult, bool, error) {
	if evidence.Digest(ref).Valid() {
		found, err := CloudOrderExists(ctx, root, ref)
		if !found || err != nil {
			return CloudResult{}, found, err
		}
		r, err := CloudHistory(ctx, root, ref, "verify")
		if errors.Is(err, store.ErrNotFound) {
			return CloudResult{}, true, ErrCloudVerificationSource
		}
		if err != nil {
			return CloudResult{}, true, err
		}
		if r.ID != "" || r.StartedAt.IsZero() {
			return CloudResult{}, true, ErrCloudVerificationSource
		}
		return r, true, nil
	}
	r, found, err := ShowCloudAttempt(ctx, root, ref)
	if !found || err != nil {
		return r, found, err
	}
	if r.Operation != "apply" || r.Origin == "" {
		return CloudResult{}, true, ErrCloudVerificationSource
	}
	h, err := CloudHistory(ctx, root, r.Digest, "verify")
	if err != nil {
		return CloudResult{}, true, err
	}
	origin := h.ID
	if origin == "" {
		origin = h.Digest
	}
	if r.Origin != origin || (!r.Previous && r.ID != origin) {
		return CloudResult{}, true, ErrCloudVerificationSource
	}
	return r, true, nil
}
