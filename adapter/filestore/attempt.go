package filestore

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/journal"

	"github.com/gatework/firemon/deploy"
)

func pendingPath(host netip.Addr) string { return "pending/" + store.Name(host.Unmap().String()) }
func attemptPath(id string) string       { return "attempts/" + id + "/result.json" }

// Pending reports the outstanding write on this physical member without
// taking the write lock or creating any files.
func (j *ReceiptHistory) Pending(ctx context.Context, host netip.Addr) (string, error) {
	var id string
	err := j.files.ReadJSON(ctx, pendingPath(host), 4096, &id)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	if err == nil && id == "" {
		return "", errors.New("filestore: empty physical write marker")
	}
	return id, err
}

// Attempt opens an invocation and recovers an interrupted command journal.
// Its ID and approval cannot be changed by replacing the result alone.
func (j *ReceiptHistory) Attempt(ctx context.Context, id string) (r deploy.Attempt, err error) {
	at, err := journal.OpenAttempt(ctx, j.files.Root(), id)
	if err != nil {
		return r, err
	}
	defer func() { err = errors.Join(err, at.Close()) }()
	if err := j.files.ReadJSON(ctx, attemptPath(id), 0, &r); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return deploy.Attempt{ID: at.ID, Plan: at.Plan, Status: "incomplete"}, nil
		}
		return r, err
	}
	if r.ID != at.ID || r.Plan != at.Plan || (!r.Previous && r.ReviewDigest != "" && string(r.ReviewDigest) != at.Plan) ||
		(r.Operation == "apply" && !r.Previous && r.Origin != "" && r.Origin != id) {
		return r, errors.New("filestore: execution binding mismatch")
	}
	if r.Status != "running" {
		return r, nil
	}
	r.Status = "incomplete"
	records, err := at.Records(ctx, at.Plan)
	if err != nil {
		return r, err
	}
	if len(records) > 1 {
		return r, errors.New("filestore: multiple devices in one attempt")
	}
	if len(records) == 1 {
		rec := records[0]
		// The phase checkpoint precedes the command journal and can contain
		// a more recent write intent after a crash.
		if r.Record.Status == "" || r.Operation == "verify" {
			r.Record = rec
		} else if !sameExecution(r.Record.Identity, rec.Identity) {
			return r, errors.New("filestore: mismatched command history")
		}
	}
	return r, nil
}

func sameExecution(a, b apply.Identity) bool {
	return a.PlanID == b.PlanID && a.PlanDigest == b.PlanDigest && a.Baseline == b.Baseline &&
		a.Device.Mgmt.Unmap() == b.Device.Mgmt.Unmap() && a.Device.Platform == b.Device.Platform
}

// Begin binds the approval and persists a running result before any
// connection. The member lock is independent of which plan is running.
func (j *Executions) Begin(ctx context.Context, initial deploy.Attempt, host netip.Addr) (deploy.AttemptLog, error) {
	if !j.selection.Writable() && (initial.Operation != "verify" || initial.Source == "") {
		return nil, ErrHistoricalJournal
	}
	if err := j.selection.Recheck(ctx); err != nil {
		return nil, err
	}
	active, err := store.OpenExisting(j.selection.Active())
	if err != nil {
		return nil, err
	}
	if !host.IsValid() || !evidence.Digest(initial.Plan).Valid() {
		return nil, deploy.ErrReviewMismatch
	}
	at, err := journal.StartAttempt(ctx, j.files.Root(), initial.Plan)
	if err != nil {
		return nil, err
	}
	l := &attemptLog{active: active, history: j.executionHistory, at: at, host: host.Unmap()}
	initial.ID = l.ID()
	if err := l.Save(ctx, initial); err != nil {
		return nil, errors.Join(err, at.Close())
	}
	return l, nil
}

type attemptLog struct {
	active  *store.Store
	history *ReceiptHistory
	at      *journal.Attempt
	host    netip.Addr
}

func (l *attemptLog) Close() error { return l.at.Close() }

func (l *attemptLog) ID() string { return l.at.ID }

// memberWait bounds contention, independent of the caller's own deadline.
// Only the physical member lock may be waited on. No command is retried.
const memberWait = 30 * time.Second

func (l *attemptLog) Lock(ctx context.Context) (string, func() error, error) {
	active := l.active
	lock, err := active.Lock(ctx, pendingPath(l.host), memberWait)
	if err != nil {
		return "", nil, memberLockError(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return "", nil, errors.Join(memberLockError(ctx, err), lock.Close())
	}
	if active.Root() != l.history.files.Root() {
		current := ReceiptHistory{files: active}
		if pending, err := current.Pending(ctx, l.host); err != nil || pending != "" {
			return "", nil, errors.Join(deploy.ErrUnconfirmedExecution, err, lock.Close())
		}
	}
	id, err := l.history.Pending(ctx, l.host)
	if err != nil {
		return "", nil, errors.Join(err, lock.Close())
	}
	return id, lock.Close, nil
}

func memberLockError(ctx context.Context, err error) error {
	code := failure.CodeStorage
	switch {
	case errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil:
		// netops exhausted its own wait, not the caller's deadline.
		code = failure.CodeBusy
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		code = failure.Primary(err)
	}
	return failure.Wrap(code, "deploy", err).Because("member_lock")
}

func (l *attemptLog) Mark(ctx context.Context) error {
	_, err := l.history.files.WriteJSON(ctx, pendingPath(l.host), l.ID())
	return err
}

func (l *attemptLog) Clear(ctx context.Context, owner string) error {
	pending, err := l.history.Pending(ctx, l.host)
	if err != nil || pending == "" {
		return err
	}
	if pending != owner {
		return deploy.ErrUnconfirmedExecution
	}
	return l.history.files.Remove(pendingPath(l.host))
}

func (l *attemptLog) Save(ctx context.Context, r deploy.Attempt) error {
	if r.ID != l.ID() || r.Plan != l.at.Plan {
		return deploy.ErrReviewMismatch
	}
	_, err := l.history.files.WriteJSON(ctx, attemptPath(r.ID), r)
	return err
}

func (l *attemptLog) Commands(deviceID string) apply.Journal {
	return l.at.Execution(l.at.Plan, deviceID)
}
