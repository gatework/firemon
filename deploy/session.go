package deploy

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/gatework/firemon"
	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/failure"
)

// GuardedCandidateSession acquires device-native isolation for a candidate
// from configuration and commit activity by other sessions. A client-side
// lease does not meet this contract. CommitState must report attempts and
// acknowledgements made through the returned transaction. Preflight the
// entire reviewed body before requesting the first device lock.
type GuardedCandidateSession interface {
	LockCandidate(ctx context.Context, body []change.Command) (CandidateTransaction, error)
}

// CandidateTransaction lends an isolated candidate on the same device session
// used for precheck and readback. Close releases only this transaction's lock
// and must never commit or discard another administrator's changes.
type CandidateTransaction interface {
	CheckClean(ctx context.Context) error
	// Commit submits the preflighted body at most once.
	Commit(ctx context.Context) error
	Close(ctx context.Context) error
}

// ErrCandidateIsolation reports that the transport cannot establish
// device-side isolation for a candidate transaction.
var ErrCandidateIsolation = errors.New("deploy: device-side candidate isolation unavailable")

type readSession struct {
	Session
	profile         firemon.DeploymentProfile
	unversioned     bool
	version         *string
	readVersion     bool
	candidateBody   []change.Command
	candidateIssue  string
	commitAttempted bool
	commitConfirmed bool
	transaction     CandidateTransaction
	raw, normalized *firemon.Firewall
}

func (s *readSession) Read(ctx context.Context) (*firemon.Firewall, error) {
	fw, err := s.Session.Read(ctx)
	s.raw, s.normalized = fw, fw
	if err != nil || fw == nil || !s.profile.OptionalVersion {
		return fw, err
	}
	version := fw.Version()
	if (s.readVersion || *s.version != "") && version != *s.version {
		return nil, ErrDrift
	}
	*s.version, s.readVersion = version, true
	if s.unversioned && version != "" {
		cfg := fw.Config()
		cfg.Version = ""
		s.normalized, err = firemon.Compile(cfg)
	}
	return s.normalized, err
}

func (s *readSession) Write(ctx context.Context, cmd change.Command) error {
	if s.candidateBody == nil {
		return s.Session.Write(ctx, cmd)
	}
	if cmd.Text != s.profile.CandidateBoundary || s.transaction == nil {
		return errors.New("deploy: unexpected candidate transaction boundary")
	}
	err := s.transaction.Commit(ctx)
	// Freeze the evidence from this submission. A nil result alone proves
	// neither that the device acknowledged the commit nor that it was unsent.
	candidate, attempted, confirmed := s.CommitState()
	s.commitConfirmed = candidate && attempted && confirmed
	s.commitAttempted = attempted || confirmed || !candidate || err == nil
	if err == nil && !s.commitConfirmed {
		err = failure.New(failure.CodeUnconfirmed, "deploy: candidate submission").Because("missing_commit_evidence")
	}
	s.candidateIssue = failure.Reason(err)
	return err
}

// PrepareWrites forwards a running change batch. A candidate transaction
// submits the real command list through its own guarded commit procedure.
func (s *readSession) PrepareWrites(ctx context.Context, commands []change.Command) error {
	if p, ok := s.Session.(apply.WritePreparer); ok && s.candidateBody == nil {
		return p.PrepareWrites(ctx, commands)
	}
	return nil
}

func (s *readSession) lockCandidate(ctx context.Context) error {
	guarded, ok := s.Session.(GuardedCandidateSession)
	if !ok {
		return failure.Wrap(failure.CodeUnsupported, "deploy: acquire candidate isolation", ErrCandidateIsolation).Because("candidate_isolation_unavailable")
	}
	tx, err := guarded.LockCandidate(ctx, s.candidateBody)
	s.transaction = tx
	if err != nil {
		return fmt.Errorf("deploy: acquiring device candidate isolation: %w", err)
	}
	if tx == nil {
		return failure.New(failure.CodeProtocol, "deploy: acquire candidate isolation").Because("missing_candidate_transaction")
	}
	if candidate, attempted, confirmed := s.CommitState(); !candidate || attempted || confirmed {
		return failure.New(failure.CodeProtocol, "deploy: acquire candidate isolation").Because("invalid_initial_commit_state")
	}
	if err := tx.CheckClean(ctx); err != nil {
		return fmt.Errorf("deploy: checking candidate under device lock: %w", err)
	}
	return nil
}

func (s *readSession) closeCandidate(ctx context.Context) error {
	if s.transaction == nil {
		return nil
	}
	pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
	defer cancel()
	if err := s.transaction.Close(pctx); err != nil {
		return failure.Wrap(failure.CodeUnconfirmed, "deploy: release candidate isolation", err).Because("candidate_isolation_release_failed")
	}
	return nil
}

func (p *checkedPlan) transport(s Session, unversioned bool, r *Receipt) (*readSession, error) {
	t := &readSession{Session: s, profile: p.profile, unversioned: unversioned, version: &r.LiveVersion}
	candidate, _, _ := s.CommitState()
	if candidate != (p.profile.CandidateBoundary != "") {
		return nil, errors.New("deploy: transaction mode differs from reviewed platform")
	}
	if !candidate {
		return t, nil
	}
	n := len(p.commands) - 1
	if n < 1 || p.commands[n].Text != p.profile.CandidateBoundary {
		return nil, errors.New("deploy: native batch requires reviewed commands and a final commit")
	}
	t.candidateBody = slices.Clone(p.commands[:n])
	p.nativeCommit, r.NativeCommit, r.CandidateBatch = true, true, true
	return t, nil
}
