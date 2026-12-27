package netconnector

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"strings"

	"github.com/gatework/net-connector/driver"
	"github.com/gatework/net-connector/terminal"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/failure"

	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/platform"
)

type candidateCLI interface {
	commandSource
	Prompt() string
	PreflightSharedCommit(ctx context.Context, body []change.Command) error
	PreflightSharedLocks(ctx context.Context, locks []driver.SharedLock) error
	LockShared(ctx context.Context, lock driver.SharedLock) error
	CommitShared(ctx context.Context, body []change.Command) (terminal.Receipt, error)
}

type candidateTransaction struct {
	cli                                 candidateCLI
	checks                              platform.CandidateChecks
	body                                []change.Command
	admin, version, token               string
	locks                               []candidateLock
	ready, closed, attempted, confirmed bool
}

type candidateLock struct {
	list    string
	release driver.SharedLock
}

var _ deploy.GuardedCandidateSession = (*session)(nil)

// LockCandidate binds one preflighted batch to this session. Even a partially
// acquired pair is returned to deploy so Close runs with a bounded cleanup
// context after an interrupted or unconfirmed lock request.
func (s *session) LockCandidate(ctx context.Context, body []change.Command) (deploy.CandidateTransaction, error) {
	checks, ok := platform.CandidateFor(s.vendor)
	if !ok {
		if platform.DeploymentFor(s.vendor).Platform == "" {
			return nil, ErrUnsupportedVendor
		}
		return nil, failure.Wrap(failure.CodeUnsupported, "candidate", deploy.ErrCandidateIsolation)
	}
	if s.candidate != nil {
		return nil, failure.New(failure.CodeBusy, "candidate already used")
	}
	tx := &candidateTransaction{cli: s.s, checks: checks, token: "firemon-" + rand.Text()}
	s.candidate = tx
	return tx, tx.acquire(ctx, body)
}

func (t *candidateTransaction) CheckClean(ctx context.Context) error {
	if !t.ready || t.closed || t.attempted {
		return deploy.ErrCandidateIsolation
	}
	diff, err := t.cli.Show(ctx, t.checks.Diff)
	if err != nil {
		return err
	}
	if strings.TrimSpace(diff) != "" {
		return failure.New(failure.CodeBusy, "candidate").Because("candidate_dirty")
	}
	for _, lock := range t.locks {
		if err := t.checkOwnership(ctx, lock.list); err != nil {
			return err
		}
	}
	return nil
}

func (t *candidateTransaction) Commit(ctx context.Context) error {
	// The last live precheck is followed by durable write-intent journaling.
	// Revalidate the candidate and both locks after that window.
	if err := t.CheckClean(ctx); err != nil {
		return err
	}
	t.attempted = true
	rec, err := t.cli.CommitShared(ctx, t.body)
	t.confirmed = rec.Evidence != ""
	if err == nil && !t.confirmed {
		return failure.New(failure.CodeUnconfirmed, "candidate").Because("missing_commit_evidence")
	}
	return err
}

func (t *candidateTransaction) Close(ctx context.Context) error {
	if t.closed {
		return nil
	}
	t.closed = true
	var err error
	for _, lock := range slices.Backward(t.locks) {
		err = errors.Join(err, t.release(ctx, lock))
	}
	return err
}

func (t *candidateTransaction) acquire(ctx context.Context, body []change.Command) error {
	t.body = slices.Clone(body)
	if err := t.cli.PreflightSharedCommit(ctx, t.body); err != nil {
		if failure.Reason(err) != "candidate_edit" {
			return err
		}
		for _, cmd := range t.body {
			if reason := t.checks.EditReason(cmd.Text); reason != "" {
				return failure.Wrap(failure.CodeUnsupported, "candidate edit", err).Because(reason)
			}
		}
		return err
	}
	info, err := t.cli.Show(ctx, t.checks.SystemInfo)
	if err != nil {
		return err
	}
	var ok bool
	t.admin, t.version, ok = t.checks.Identity(t.cli.Prompt(), info)
	if !ok {
		return failure.New(failure.CodeUnsupported, "candidate").Because("candidate_scope_unconfirmed")
	}
	actions := []driver.SharedLock{
		{Action: driver.AcquireConfigLock, Token: t.token},
		{Action: driver.AcquireCommitLock, Token: t.token},
		{Action: driver.ReleaseCommitLock, Admin: t.admin},
		{Action: driver.ReleaseConfigLock},
	}
	if err := t.cli.PreflightSharedLocks(ctx, actions); err != nil {
		return err
	}
	for i, list := range []string{t.checks.ConfigLocks, t.checks.CommitLocks} {
		t.locks = append(t.locks, candidateLock{list, actions[len(actions)-1-i]})
		if err := t.cli.LockShared(ctx, actions[i]); err != nil {
			return err
		}
		if err := t.checkOwnership(ctx, list); err != nil {
			return err
		}
	}
	t.ready = true
	return nil
}

func (t *candidateTransaction) checkOwnership(ctx context.Context, list string) error {
	out, err := t.cli.Show(ctx, list)
	if err != nil {
		return err
	}
	if !t.checks.Owns(out, t.admin, t.token) {
		return failure.New(failure.CodeLocked, "candidate").Because("candidate_lock_not_owned")
	}
	return nil
}

func (t *candidateTransaction) release(ctx context.Context, lock candidateLock) error {
	out, err := t.cli.Show(ctx, lock.list)
	if err != nil {
		return err
	}
	if !strings.Contains(out, t.token) {
		return nil // Not acquired, already released by commit, or replaced.
	}
	if !t.checks.Owns(out, t.admin, t.token) {
		return deploy.ErrCandidateIsolation
	}
	if err := t.cli.LockShared(ctx, lock.release); err != nil {
		return err
	}
	out, err = t.cli.Show(ctx, lock.list)
	if err != nil {
		return err
	}
	if strings.Contains(out, t.token) {
		return failure.New(failure.CodeUnconfirmed, "candidate").Because("candidate_lock_not_released")
	}
	return nil
}
