package workflow

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/journal"

	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/planfile"
)

// AttemptResult identifies one invocation and its observations, including a
// repeated apply which found a prior physical receipt before opening a session.
type AttemptResult struct {
	deploy.Receipt
	ID          string       `json:"execution_id"`
	Plan        string       `json:"plan"`
	Source      string       `json:"source_execution_id,omitempty"`
	Operation   string       `json:"operation"`
	Status      string       `json:"status"`
	Failure     failure.Code `json:"failure,omitempty"`
	Observation string       `json:"observation,omitempty"`
}

func pendingPath(host netip.Addr) string { return "pending/" + store.Name(host.Unmap().String()) }

// PendingAttempt reads the outstanding physical write without acquiring a lease or changing its receipt.
func PendingAttempt(ctx context.Context, root string, host netip.Addr) (string, error) {
	files, err := store.OpenExisting(root)
	if err != nil {
		return "", err
	}
	var id string
	err = files.ReadJSON(ctx, pendingPath(host), 4096, &id)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	return id, err
}

func attemptPath(id string) string { return "attempts/" + id + "/result.json" }

// ShowAttempt resolves the durable binding and recovers unfinished command progress.
func ShowAttempt(ctx context.Context, root, id string) (r AttemptResult, err error) {
	at, err := journal.OpenAttempt(ctx, root, id)
	if err != nil {
		return r, err
	}
	defer at.Close()
	files, err := store.OpenExisting(root)
	if err != nil {
		return r, err
	}
	if err := files.ReadJSON(ctx, attemptPath(id), 0, &r); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return AttemptResult{ID: at.ID, Plan: at.Plan, Status: "incomplete"}, nil
		}
		return r, err
	}
	if r.ID != at.ID || r.Plan != at.Plan || (!r.Previous && r.ReviewDigest != "" && string(r.ReviewDigest) != at.Plan) || (r.Operation == "apply" && !r.Previous && r.Origin != "" && r.Origin != id) {
		return r, errors.New("change: execution binding mismatch")
	}
	if r.Status == "running" {
		r.Status = "incomplete"
		records, err := at.Records(ctx, at.Plan)
		if err != nil {
			return r, err
		}
		if len(records) > 1 {
			return r, errors.New("change: multiple devices in one attempt")
		}
		if len(records) == 1 {
			p, err := InspectPlan(ctx, root, r.Plan)
			if err != nil {
				return r, err
			}
			if !deploy.MatchesRecord(p.Document, records[0]) {
				return r, errors.New("change: mismatched command history")
			}
			// The receipt is written before the secondary command journal. Its
			// pending intent can therefore be newer than that journal after a crash.
			if r.Record.Status == "" || r.Operation == "verify" {
				r.Record = records[0]
			}
		}
	}
	return r, nil
}

// Connection resolves credentials and guards only after the attempt is bound.
type Connection func(bootstrap.Platform) (deploy.Opener, deploy.Guard, *deploy.Publication, error)

// RunChange allocates an attempt for each apply and verification, including a failed connection.
func RunChange(ctx context.Context, root string, p *StoredPlan, source string, confirm evidence.Digest, connect Connection, now func() time.Time) (r AttemptResult, resultErr error) {
	if err := p.Document.CheckModel(); err != nil {
		return r, err
	}
	r.Plan, r.Operation, r.Source = string(p.Document.Digest()), "apply", source
	if source != "" {
		original, err := ShowAttempt(ctx, root, source)
		if err != nil {
			return r, err
		}
		if original.Operation != "apply" || original.Plan != r.Plan {
			return r, errors.New("change: original apply attempt required")
		}
		r.Operation = "verify"
	} else if !confirm.Valid() || confirm != p.Document.Digest() {
		return r, deploy.ErrReviewMismatch
	}
	at, err := journal.StartAttempt(ctx, root, r.Plan)
	if err != nil {
		return r, err
	}
	defer at.Close()
	r.ID, r.Status = at.ID, "running"
	files, err := store.OpenExisting(root)
	if err != nil {
		return r, err
	}
	if _, err := files.WriteJSON(ctx, attemptPath(at.ID), r); err != nil {
		return r, err
	}
	defer func() {
		r.Status = "complete"
		if resultErr != nil {
			r.Status = "incomplete"
			r.Failure = failure.Primary(resultErr)
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
		defer cancel()
		_, err := files.WriteJSON(ctx, attemptPath(at.ID), r)
		resultErr = errors.Join(resultErr, err)
	}()
	global, err := filestore.OpenExecutions(root)
	if err != nil {
		return r, err
	}
	defer global.Close()
	h := &attemptHistory{Executions: global, at: at, files: files, result: &r, marker: pendingPath(p.Target.Mgmt)}
	resultErr = h.run(ctx, p, confirm, connect, now)
	return r, resultErr
}

// ErrPersistenceUnknown reports a running configuration without a save or commit acknowledgement.
var ErrPersistenceUnknown = failure.Wrap(failure.CodeUnconfirmed, "change", errors.New("running state verified; persistence unconfirmed"))

type attemptHistory struct {
	*filestore.Executions
	at     *journal.Attempt
	files  *store.Store
	result *AttemptResult
	marker string
	marked bool
}

func (h *attemptHistory) Execution(plan, dev string) apply.Journal {
	return journals{h.at.Execution(h.at.Plan, dev), h.Executions.Execution(plan, dev)}
}

type journals [2]apply.Journal

func (j journals) Write(ctx context.Context, r apply.Record) error {
	if err := j[0].Write(ctx, r); err != nil {
		return err
	}
	return j[1].Write(ctx, r)
}

func (h *attemptHistory) SaveReceipt(ctx context.Context, r deploy.Receipt) error {
	r.Origin = h.at.ID
	if r.MayHaveWritten() && !h.marked {
		if _, err := h.files.WriteJSON(ctx, h.marker, h.at.ID); err != nil {
			return err
		}
		h.marked = true
	}
	result := *h.result
	result.Receipt = r
	if _, err := h.files.WriteJSON(ctx, attemptPath(h.at.ID), result); err != nil {
		return err
	}
	return h.Executions.SaveReceipt(ctx, r)
}

func (h *attemptHistory) run(ctx context.Context, p *StoredPlan, confirm evidence.Digest, connect Connection, now func() time.Time) error {
	lock, err := h.files.Lock(ctx, h.marker, 30*time.Second)
	if err != nil {
		return err
	}
	defer lock.Close()
	var pending string
	if err := h.files.ReadJSON(ctx, h.marker, 4096, &pending); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	r := h.result
	if pending != "" && pending != r.Source {
		return failure.Wrap(failure.CodeUnconfirmed, "change", fmt.Errorf("unresolved write on %s; verify execution %s", p.Target.ID, pending))
	}
	if r.Source == "" {
		prev, found, err := deploy.PreviousReview(ctx, h, p.Document)
		if found || err != nil {
			r.Receipt = prev
			return err
		}
	}
	if r.Source != "" && p.baseline == nil {
		return fmt.Errorf("%w: verification requires the original model; import its matching snapshot with change --plan --plan-file", planfile.ErrReview)
	}
	platform, err := p.platform()
	if err != nil {
		return err
	}
	open, guard, refresh, err := connect(platform)
	if err != nil {
		return err
	}
	if now == nil {
		now = time.Now
	}
	at := now()
	if r.Source != "" {
		at = p.Document.ReviewedAt()
	}
	req, err := p.request(ctx, h.files.Root(), open, guard, platform, at)
	if err != nil {
		return err
	}
	req.Publication = refresh
	if r.Source != "" {
		return h.verify(ctx, open, guard, req, pending, now)
	}
	req.Confirm = confirm
	d := deploy.New(open, deploy.Options{Guard: guard, Journal: h, Writer: deploy.WriterFunc(func(plan *design.Plan) (change.Script, error) {
		s, err := platform.Render(plan)
		return platform.DeploymentScript(s), err
	}), Now: now})
	r.Receipt, err = d.Deploy(ctx, req)
	if !r.Previous {
		r.Origin = h.at.ID
	}
	if h.marked && (err == nil || !r.MayHaveWritten() || (r.Persistence == deploy.Confirmed && r.Readback == deploy.Confirmed && !r.ReportUnconfirmed)) {
		err = errors.Join(err, h.files.Remove(h.marker))
	}
	return err
}

func (h *attemptHistory) verify(ctx context.Context, open deploy.Opener, guard deploy.Guard, req deploy.Request, pending string, now func() time.Time) error {
	r := h.result
	original, err := ShowAttempt(ctx, h.files.Root(), r.Source)
	if err != nil {
		return err
	}
	j := h.at.Execution(h.at.Plan, req.Review.Target().ID)
	r.Receipt, err = deploy.Verify(ctx, open, guard, j, req, original.Receipt, now)
	switch r.Record.Observed {
	case req.Review.Expected():
		r.Observation = "expected"
	case req.Review.Baseline():
		r.Observation = "baseline"
	case "":
	default:
		r.Observation = "diverged"
	}
	if err != nil {
		return err
	}
	if r.Observation == "expected" && original.Persistence != deploy.Confirmed {
		return ErrPersistenceUnknown
	}
	if original.MayHaveWritten() {
		if original.ReviewDigest != req.Review.Digest() {
			return deploy.ErrReviewMismatch
		}
		if err := h.Reconcile(ctx, original.Receipt, deploy.Reconciliation{Attempt: h.at.ID, Observed: r.Record.Observed}); err != nil {
			return err
		}
	}
	if pending == r.Source {
		if err := h.files.Remove(h.marker); err != nil {
			return err
		}
	}
	if r.Observation == "baseline" {
		return deploy.ErrNotApplied
	}
	return nil
}
