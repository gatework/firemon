package workflow

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/store"

	"github.com/gatework/firemon/adapter/aliyun"
	v "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

// CloudAPI addresses one account and policy scope through the provider API.
type CloudAPI interface {
	Collect(ctx context.Context, target v.Target) (v.Snapshot, error)
	// Execute must compare the entire current table, objects and protection
	// evidence with expected before sending at most one mutation.
	Execute(ctx context.Context, expected v.Snapshot, operation v.Operation) (aliyun.Receipt, error)
}

// CloudStep records a write intent before dispatch and its provider identity
// after acknowledgment. An unacknowledged intent must never be resent.
type CloudStep struct {
	Index     int    `json:"index"`
	Verb      string `json:"verb"`
	Kind      string `json:"kind"`
	Ref       string `json:"ref,omitempty"`
	UUID      string `json:"uuid,omitempty"`
	RequestID string `json:"request_id,omitempty"`
	State     string `json:"state"`
}

// CloudResult keeps control-plane readback and data-plane evidence distinct.
type CloudResult struct {
	Failure      failure.Code `json:"failure,omitempty"`
	ID           string       `json:"execution_id,omitempty"`
	Operation    string       `json:"operation,omitempty"`
	Source       string       `json:"source_execution_id,omitempty"`
	Origin       string       `json:"origin_execution_id,omitempty"`
	Digest       string       `json:"digest"`
	Action       string       `json:"action"`
	Status       string       `json:"status"`
	ControlPlane string       `json:"control_plane"`
	DataPlane    string       `json:"data_plane"`
	Snapshot     string       `json:"snapshot,omitempty"`
	StartedAt    time.Time    `json:"started_at"`
	ConfirmedAt  time.Time    `json:"confirmed_at,omitzero"`
	Steps        []CloudStep  `json:"steps"`
	Previous     bool         `json:"previous,omitempty"`
	NotSent      *CloudStep   `json:"not_sent,omitempty"`
	ReversedBy   string       `json:"reversed_by,omitempty"`
	PriorPending string       `json:"prior_pending,omitempty"`
	Log          *aliyun.Log  `json:"traffic_log,omitempty"`
}

func cloudAction(p CloudOrder) string {
	if p.Original != "" {
		return "rollback"
	}
	return "apply"
}

func cloudResultPath(digest string) string { return "cloud/plans/" + digest + "/result.json" }

// missingCloudResultError identifies the approval whose own receipt is absent.
// Missing a readback or a linked rollback receipt cannot authorize another write.
type missingCloudResultError struct{ digest string }

func (e missingCloudResultError) Error() string {
	return fmt.Sprintf("%s: %v", cloudResultPath(e.digest), store.ErrNotFound)
}

func (missingCloudResultError) Unwrap() error { return store.ErrNotFound }

// CloudHistory reads a receipt without contacting the provider.
func CloudHistory(ctx context.Context, root, digest, action string) (CloudResult, error) {
	p, err := readCloudOrder(ctx, root, digest)
	if err != nil {
		return CloudResult{}, err
	}
	files, err := store.OpenExisting(root)
	if err != nil {
		return CloudResult{}, err
	}
	r, err := readCloudResult(ctx, files, p, action)
	if err != nil || p.Original != "" {
		return r, err
	}
	undone, err := linkedCloudRollback(ctx, files, digest)
	if err != nil {
		return r, err
	}
	if len(undone.Steps) > 0 {
		r.ReversedBy, r.Status, r.ControlPlane, r.DataPlane = undone.Digest, "rolling_back", "pending", "pending"
		if undone.Status == "confirmed" || undone.Status == "rolled_back" {
			r.Status = "rolled_back"
		}
	}
	return r, nil
}

func linkedCloudRollback(ctx context.Context, files *store.Store, digest string) (CloudResult, error) {
	var reverse string
	if err := files.ReadJSON(ctx, reversePath(digest), 4096, &reverse); errors.Is(err, store.ErrNotFound) {
		return CloudResult{}, nil
	} else if err != nil {
		return CloudResult{}, err
	}
	undo, err := readCloudOrder(ctx, files.Root(), reverse)
	if err != nil || undo.Original != digest {
		return CloudResult{}, errors.New("cloud receipt: rollback binding mismatch")
	}
	return readCloudResult(ctx, files, undo, "rollback")
}

func cloudPendingPath(account string) string {
	return "cloud/pending/" + string(evidence.DigestString(account))
}

func reversePath(digest string) string { return "cloud/plans/" + digest + "/reversed-by.json" }

func readCloudResult(ctx context.Context, files *store.Store, p CloudOrder, action string) (CloudResult, error) {
	var r CloudResult
	if err := files.ReadJSON(ctx, cloudResultPath(p.Digest), cloudFileLimit, &r); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			// A lost receipt must not turn a dispatched approval into a new
			// one, even if a subsequent change restored its baseline.
			names, err := files.List("cloud/plans/" + p.Digest)
			if err != nil {
				return r, err
			}
			for _, name := range names {
				if strings.HasPrefix(name, "readback-") || name == "reversed-by.json" || name == "dispatch.json" {
					return r, errors.New("cloud receipt: missing result for previously dispatched approval")
				}
			}
			return r, missingCloudResultError{p.Digest}
		}
		return r, err
	}
	if r.Digest != p.Digest || r.Action != cloudAction(p) || (action != "" && action != "verify" && action != r.Action) {
		return CloudResult{}, errors.New("cloud receipt: approval or action mismatch")
	}
	if r.ControlPlane == "confirmed" {
		if err := checkCloudReceipt(ctx, files, p, r); err != nil {
			return CloudResult{}, err
		}
	} else if r.Status == "confirmed" || r.Status == "rolled_back" || r.Status == "partial" || r.DataPlane == "confirmed" {
		return CloudResult{}, errors.New("cloud receipt: missing control-plane proof")
	}
	return r, nil
}

func checkCloudReceipt(ctx context.Context, files *store.Store, p CloudOrder, result CloudResult) error {
	script, err := v.ParseScript(p.Forward)
	if err != nil {
		return err
	}
	r := cloudRun{files: files, order: p, result: result, script: script}
	if result.Status == "confirmed" && (len(result.Steps) != len(script.Operations) || result.StartedAt.IsZero() || result.ConfirmedAt.Before(result.StartedAt)) {
		return errors.New("cloud receipt: incomplete or undated execution")
	}
	live, err := r.readConfirmed(ctx)
	if err != nil {
		return err
	}
	if err := r.matchesPrefix(live); err != nil {
		return err
	}
	if result.Status == "rolled_back" {
		return r.checkRestoration(ctx, live)
	}
	if result.DataPlane == "confirmed" {
		f, action, ok := r.logFilter(live)
		if result.Status != "confirmed" || !ok || result.Log == nil || !cloudLogMatches(*result.Log, f, action, live.Target) {
			return errors.New("cloud receipt: traffic log does not match the reviewed flow, time and rule")
		}
	}
	return nil
}

type cloudRun struct {
	files  *store.Store
	order  CloudOrder
	api    CloudAPI
	script v.Script
	result CloudResult
	marker string
	origin string
}

// RunCloud dispatches explicitly confirmed writes and records each invocation.
func RunCloud(ctx context.Context, root, ref, action, confirm string, api CloudAPI) (CloudResult, error) {
	return RunCloudWithClient(ctx, root, ref, action, confirm, func() (CloudAPI, error) { return api, nil })
}

// RunCloudWithClient binds the invocation before opening a provider client.
// A repeated write returns the original provider evidence without opening one.
func RunCloudWithClient(ctx context.Context, root, ref, action, confirm string, open func() (CloudAPI, error)) (CloudResult, error) {
	digest, source := ref, ""
	if action == "verify" {
		r, found, err := CloudVerificationSource(ctx, root, ref)
		if err != nil {
			return CloudResult{}, err
		}
		if !found {
			return CloudResult{}, ErrCloudVerificationSource
		}
		digest, source = r.Digest, ref
	}
	p, err := readCloudOrder(ctx, root, digest)
	if err != nil {
		return CloudResult{}, err
	}
	if source == "" && (action != cloudAction(p) || confirm != digest) {
		return CloudResult{}, errors.New("cloud change: confirm the digest of the reviewed action")
	}
	files, err := store.OpenExisting(root)
	if err != nil {
		return CloudResult{}, err
	}
	return recordCloudAttempt(ctx, files, p, source, func(id string) (CloudResult, error) {
		return runCloudAction(ctx, files, p, id, action, open)
	})
}

func runCloudAction(ctx context.Context, files *store.Store, p CloudOrder, id, action string, open func() (CloudAPI, error)) (result CloudResult, err error) {
	// Address books can be shared by multiple rule groups or local aliases.
	marker := cloudPendingPath(p.Baseline.Target.AccountID)
	lock, err := files.Lock(ctx, marker, 30*time.Second)
	if err != nil {
		return CloudResult{}, err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()

	verify := action == "verify"
	run := cloudRun{files: files, order: p, marker: marker, origin: id}
	r, err := CloudHistory(ctx, files.Root(), p.Digest, action)
	switch {
	case err == nil && !verify:
		r.Previous = true
		if r.Status != "confirmed" {
			return r, fmt.Errorf("cloud change: previous %s receipt is %s; verify without resending", action, r.Status)
		}
		return r, nil
	case err == nil && r.ReversedBy != "":
		return r, fmt.Errorf("cloud change: original execution superseded by rollback %s", r.ReversedBy)
	case err == nil:
		// Retain the write identity and its time window. This verification's
		// evidence comes from its own configuration read and traffic-log query.
		r.Status, r.ControlPlane, r.DataPlane = "pending", "pending", "pending"
		r.Log, r.Snapshot = nil, ""
		run.result = r
	case verify || !errors.Is(err, missingCloudResultError{p.Digest}):
		return CloudResult{}, err
	}

	if open == nil {
		return run.result, errors.New("cloud change: provider connection required")
	}
	if run.api, err = open(); err != nil {
		return run.result, err
	}
	if run.api == nil {
		return run.result, errors.New("cloud change: provider connection required")
	}
	if run.script, err = v.ParseScript(p.Forward); err != nil {
		return run.result, err
	}
	if verify {
		err = run.verify(ctx)
	} else {
		err = run.apply(ctx)
	}
	return run.result, err
}

func (r *cloudRun) persist(ctx context.Context) error {
	// An acknowledged write still needs its receipt when the caller cancels.
	save, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := r.files.WriteJSON(save, cloudResultPath(r.order.Digest), r.result); err != nil {
		return err
	}
	if r.origin != "" && r.result.ID == r.origin {
		// Keep the dispatching invocation's last progress even across a crash.
		// A later verification updates the canonical evidence and its own receipt.
		progress := r.result
		progress.Operation, progress.Origin = "apply", r.origin
		_, err := r.files.WriteJSON(save, cloudAttemptPath(r.origin), progress)
		return err
	}
	return nil
}

func readCloudPending(ctx context.Context, files *store.Store, marker string) (string, error) {
	var digest string
	err := files.ReadJSON(ctx, marker, 4096, &digest)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	if err == nil && !evidence.Digest(digest).Valid() {
		return "", errors.New("cloud change: invalid pending approval")
	}
	return digest, err
}

func (r *cloudRun) apply(ctx context.Context) error {
	pending, err := readCloudPending(ctx, r.files, r.marker)
	if err != nil {
		return err
	}
	if pending != "" && pending != r.order.Original {
		return fmt.Errorf("cloud change: resolve pending approval %s before writing", pending)
	}
	p := r.order
	if _, err := VerifyCloudOrder(ctx, r.files.Root(), p); err != nil {
		return err
	}
	live, err := r.collectBaseline(ctx)
	if err != nil {
		return err
	}
	// Re-evaluate protection and policy against the freshly collected baseline.
	if p.Original == "" {
		if err := v.Verify(live, r.script, p.Intent); err != nil {
			return err
		}
	}
	r.result = CloudResult{ID: r.origin, Digest: p.Digest, Action: cloudAction(p), Status: "pending", ControlPlane: "pending", DataPlane: "pending", StartedAt: time.Now().UTC(), Snapshot: r.result.Snapshot, PriorPending: pending}
	if err := r.persist(ctx); err != nil {
		return err
	}
	// Retain an independent dispatch marker after readback clears the
	// account lockout. A missing result is never proof of a fresh approval.
	if _, err := r.files.WriteJSON(ctx, "cloud/plans/"+p.Digest+"/dispatch.json", r.origin); err != nil {
		return err
	}
	if p.Original != "" {
		if _, err := r.files.WriteJSON(ctx, reversePath(p.Original), p.Digest); err != nil {
			return err
		}
	}
	if _, err := r.files.WriteJSON(ctx, r.marker, p.Digest); err != nil {
		return err
	}
	for i, op := range r.script.Operations {
		if err := r.send(ctx, op, i); err != nil {
			return err
		}
		if err := r.observe(ctx); err != nil {
			return err
		}
	}
	return r.clearPending(ctx)
}

func (r *cloudRun) collectBaseline(ctx context.Context) (v.Snapshot, error) {
	return r.collect(ctx, func(s v.Snapshot) error {
		if err := requireCloudMatch(r.order.Baseline, s, nil); err != nil {
			return fmt.Errorf("cloud change: baseline drift: %w", err)
		}
		return nil
	})
}

// collect runs under the account lock. A failed proof or an intermediate
// prefix remains available by ID but cannot be selected as the latest policy.
func (r *cloudRun) collect(ctx context.Context, check func(v.Snapshot) error) (v.Snapshot, error) {
	s, err := r.api.Collect(ctx, r.order.Baseline.Target)
	if err != nil {
		return s, err
	}
	if s.Target != r.order.Baseline.Target {
		return v.Snapshot{}, errors.New("cloud readback: target mismatch")
	}
	proofErr := check(s)
	partial := len(r.result.Steps) > 0 && len(r.result.Steps) < len(r.script.Operations)
	if proofErr == nil && !partial && len(r.result.Steps) > 0 {
		if err := r.advanceRevision(ctx, s.ObservedAt, false); err != nil {
			return v.Snapshot{}, err
		}
	}
	path, err := storeCloudSnapshot(ctx, r.files, s, proofErr != nil || partial)
	if err != nil {
		return v.Snapshot{}, errors.Join(proofErr, err)
	}
	r.result.Snapshot = path
	return s, proofErr
}

func (r *cloudRun) send(ctx context.Context, op v.Operation, index int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	bound, err := bindCloudOperation(op, r.bindings())
	if err != nil {
		return err
	}
	// A confirmed prefix includes authoritative UUIDs from the provider.
	// Use its fixed observation, never a moving latest cache entry.
	expected := r.order.Baseline
	if index > 0 {
		expected, err = r.readConfirmed(ctx)
		if err != nil {
			return err
		}
		if err := r.matchesPrefix(expected); err != nil {
			return err
		}
	}
	step := CloudStep{Index: index + 1, Verb: op.Verb, Kind: op.Kind, Ref: op.Ref, UUID: bound.UUID, State: "pending"}
	r.result.Steps = append(r.result.Steps, step)
	r.result.Status, r.result.ControlPlane = "pending", "pending"
	if err := r.persist(ctx); err != nil {
		return err
	}
	receipt, callErr := r.api.Execute(ctx, expected, bound)
	if errors.Is(callErr, aliyun.ErrNotSent) {
		return r.notSent(ctx, step, callErr)
	}
	step.RequestID = receipt.RequestID
	if op.Verb == "create" {
		step.UUID = receipt.UUID
	}
	if callErr == nil && (receipt.RequestID == "" || (op.Verb == "create" && (step.UUID == "" || strings.HasPrefix(step.UUID, "$")))) {
		callErr = errors.New("cloud write: provider did not acknowledge the operation identity")
	}
	if callErr == nil {
		step.State = "acknowledged"
	}
	r.result.Steps[index] = step
	if err := r.persist(ctx); err != nil {
		return errors.Join(callErr, err)
	}
	if callErr != nil {
		// Read any visible change immediately, while keeping an ambiguous
		// create unbound even if the observed rule has the same contents.
		return errors.Join(callErr, r.observe(ctx))
	}
	return nil
}

func (r *cloudRun) notSent(ctx context.Context, step CloudStep, err error) error {
	step.State = "not_sent"
	r.result.NotSent = &step
	r.result.Steps = r.result.Steps[:len(r.result.Steps)-1]
	if len(r.result.Steps) > 0 {
		// The previous step has already had its complete policy table read back.
		r.result.Status, r.result.ControlPlane = "partial", "confirmed"
		return errors.Join(err, r.persist(ctx))
	}
	r.result.Status, r.result.ControlPlane = "not_sent", "pending"
	if e := r.persist(ctx); e != nil {
		return errors.Join(err, e)
	}
	if errors.Is(err, aliyun.ErrDrift) {
		if e := r.advanceRevision(ctx, time.Now().UTC(), true); e != nil {
			return errors.Join(err, e)
		}
	}
	return errors.Join(err, r.clearPending(ctx))
}

func (r *cloudRun) bindings() map[string]string {
	bindings := make(map[string]string)
	for _, step := range r.result.Steps {
		if step.Verb == "create" && step.State != "pending" && step.Ref != "" && step.UUID != "" {
			bindings[step.Ref] = step.UUID
		}
	}
	return bindings
}

func bindCloudOperation(op v.Operation, bindings map[string]string) (v.Operation, error) {
	for _, field := range []*string{&op.UUID, &op.Before} {
		name, ok := strings.CutPrefix(*field, "$")
		if !ok {
			continue
		}
		if bindings[name] == "" {
			return v.Operation{}, fmt.Errorf("cloud write: no provider UUID recorded for %q", name)
		}
		*field = bindings[name]
	}
	return op, nil
}
