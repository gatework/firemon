package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"

	v "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

const cloudFileLimit = 256 << 20

// CloudOrder is a portable approval. The digest covers the scope, original
// intent, baseline and both scripts, including the source receipt for rollback.
type CloudOrder struct {
	Version          int        `json:"version"`
	Digest           string     `json:"digest"`
	Original         string     `json:"rollback_of,omitempty"`
	PreviousRollback string     `json:"previous_rollback,omitempty"`
	Baseline         v.Snapshot `json:"baseline"`
	Intent           v.Intent   `json:"intent"`
	Forward          string     `json:"forward"`
	Rollback         string     `json:"rollback"`
}

func cloudOrderDigest(p CloudOrder) (string, error) {
	p.Digest = ""
	body, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("cloud order: %w", err)
	}
	return string(evidence.DigestOf(body)), nil
}

// SealCloud validates the editable script against its original scope and
// intent and stores the reproduced, canonical scripts for review.
func SealCloud(ctx context.Context, root string, baseline v.Snapshot, intent v.Intent, script v.Script) (CloudOrder, error) {
	return sealCloud(ctx, root, baseline, intent, script, "")
}

func sealCloud(ctx context.Context, root string, baseline v.Snapshot, intent v.Intent, script v.Script, original string) (CloudOrder, error) {
	p, err := buildCloudOrder(ctx, baseline, intent, script, original)
	if err != nil {
		return CloudOrder{}, err
	}
	return p, saveCloudOrder(ctx, root, p)
}

func buildCloudOrder(ctx context.Context, baseline v.Snapshot, intent v.Intent, script v.Script, original string) (CloudOrder, error) {
	p := CloudOrder{Version: 1, Baseline: baseline, Intent: intent, Original: original}
	if script.Target != baseline.Target || !baseline.Complete || !baseline.Protected || len(script.Operations) == 0 {
		return CloudOrder{}, errors.New("cloud order: a complete protected baseline and operations for the same target are required")
	}
	var err error
	if p.Forward, err = v.RenderScript(script); err != nil {
		return CloudOrder{}, err
	}
	// All later writes consume the exact bytes approved by the operator.
	reparsed, err := v.ParseScript(p.Forward)
	if err != nil {
		return CloudOrder{}, err
	}
	next, inverse, err := v.Simulate(baseline, reparsed)
	if err != nil {
		return CloudOrder{}, err
	}
	if p.Rollback, err = v.RenderScript(inverse); err != nil {
		return CloudOrder{}, err
	}
	if original == "" {
		if err = v.VerifyContext(ctx, baseline, reparsed, intent); err != nil {
			return CloudOrder{}, err
		}
		restored, _, err := v.Simulate(next, inverse)
		if err != nil {
			return CloudOrder{}, err
		}
		if err := requireCloudMatch(baseline, restored, nil); err != nil {
			return CloudOrder{}, fmt.Errorf("cloud rollback rehearsal: %w", err)
		}
	}
	if p.Digest, err = cloudOrderDigest(p); err != nil {
		return CloudOrder{}, err
	}
	return p, nil
}

func saveCloudOrder(ctx context.Context, root string, p CloudOrder) error {
	files, err := store.Open(root)
	if err != nil {
		return err
	}
	_, err = files.WriteJSON(ctx, cloudPlanPath(p.Digest), p)
	return err
}

func cloudPlanPath(digest string) string { return "cloud/plans/" + digest + "/order.json" }

func readCloudOrder(ctx context.Context, root, digest string) (CloudOrder, error) {
	var p CloudOrder
	if !evidence.Digest(digest).Valid() {
		return p, errors.New("cloud order: invalid review digest")
	}
	files, err := store.OpenExisting(root)
	if err != nil {
		return p, err
	}
	if err := files.ReadJSON(ctx, cloudPlanPath(digest), cloudFileLimit, &p); err != nil {
		return p, err
	}
	if p.Digest != digest {
		return CloudOrder{}, errors.New("cloud order: stored binding mismatch")
	}
	return p, checkCloudOrder(p)
}

func checkCloudOrder(p CloudOrder) error {
	sum, err := cloudOrderDigest(p)
	if err != nil {
		return err
	}
	if p.Version != 1 || sum != p.Digest {
		return errors.New("cloud order: review digest mismatch")
	}
	return nil
}

// ImportCloud validates a transported approval before publishing it locally.
// A rollback additionally requires the forward receipt from this state store.
func ImportCloud(ctx context.Context, root string, p CloudOrder) (CloudOrder, error) {
	checked, err := VerifyCloudOrder(ctx, root, p)
	if err != nil {
		return CloudOrder{}, err
	}
	return checked, saveCloudOrder(ctx, root, checked)
}

// VerifyCloudOrder replays both scripts and checks the approval without
// importing it. A rollback must match the recorded and verified applied prefix.
func VerifyCloudOrder(ctx context.Context, root string, p CloudOrder) (CloudOrder, error) {
	if err := ctx.Err(); err != nil {
		return CloudOrder{}, err
	}
	if err := checkCloudOrder(p); err != nil {
		return CloudOrder{}, err
	}
	if p.Original != "" {
		rollback, err := buildCloudRollback(ctx, root, p.Original, &p)
		if err == nil && rollback.Digest != p.Digest {
			err = errors.New("cloud order: rollback no longer matches the recorded execution")
		}
		return rollback, err
	}
	script, err := v.ParseScript(p.Forward)
	if err != nil {
		return CloudOrder{}, err
	}
	checked, err := buildCloudOrder(ctx, p.Baseline, p.Intent, script, "")
	if err == nil && checked.Digest != p.Digest {
		err = errors.New("cloud order: the inverse or canonical script changed on replay")
	}
	if err != nil {
		return CloudOrder{}, err
	}
	return checked, nil
}

// ReviewCloud replays the sealed order. Edits keep the original intent and
// target and receive an independent digest only after a fresh proof.
func ReviewCloud(ctx context.Context, root, digest, editedScript string) (CloudOrder, error) {
	p, err := readCloudOrder(ctx, root, digest)
	if err != nil {
		return CloudOrder{}, err
	}
	if editedScript == "" {
		return VerifyCloudOrder(ctx, root, p)
	}
	if p.Original != "" {
		return CloudOrder{}, errors.New("cloud order: rollback must reproduce the original baseline")
	}
	script, err := v.ParseScript(editedScript)
	if err != nil {
		return CloudOrder{}, err
	}
	return SealCloud(ctx, root, p.Baseline, p.Intent, script)
}

func requireCloudMatch(expected, observed v.Snapshot, bindings map[string]string) error {
	if expected.Target != observed.Target || !observed.Complete || !observed.Protected {
		return errors.New("cloud scope: target, protection or collection changed")
	}
	ok, err := v.Matches(expected, observed, bindings)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("cloud scope: configuration differs from the reviewed state")
	}
	return nil
}

// CloudOrderExists distinguishes cloud approvals from physical-device plans.
func CloudOrderExists(ctx context.Context, root, digest string) (bool, error) {
	if !evidence.Digest(digest).Valid() {
		return false, nil
	}
	files, err := store.OpenExisting(root)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, err = files.Read(ctx, cloudPlanPath(digest), cloudFileLimit)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}
