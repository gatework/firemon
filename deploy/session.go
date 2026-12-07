package deploy

import (
	"context"
	"errors"
	"fmt"

	"github.com/gatework/firemon"
	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/failure"
)

// CandidateSession submits a candidate batch. Deploy requires a
// GuardedCandidateSession to establish device-side isolation first.
type CandidateSession interface {
	Commit(ctx context.Context, lines []string) error
}

// GuardedCandidateSession acquires device-native isolation for a candidate
// from configuration and commit activity by other sessions. A client-side
// lease does not meet this contract. CommitState must report attempts and
// acknowledgements made through the returned transaction.
type GuardedCandidateSession interface {
	LockCandidate(ctx context.Context) (CandidateTransaction, error)
}

// CandidateTransaction lends an isolated candidate on the same device session
// used for precheck and readback. Close releases only this transaction's lock
// and must never commit or discard another administrator's changes.
type CandidateTransaction interface {
	CandidateSession
	CheckClean(ctx context.Context) error
	Close(ctx context.Context) error
}

// ErrCandidateIsolation reports that the transport cannot establish
// device-side isolation for a candidate transaction.
var ErrCandidateIsolation = errors.New("deploy: device-side candidate isolation unavailable")

type readSession struct {
	Session
	unversioned     bool
	version         *string
	readVersion     bool
	candidateBody   []string
	transaction     CandidateTransaction
	raw, normalized *firemon.Firewall
}

func (s *readSession) Read(ctx context.Context) (*firemon.Firewall, error) {
	fw, err := s.Session.Read(ctx)
	s.raw, s.normalized = fw, fw
	if err != nil || fw == nil || fw.Vendor() != firemon.VendorPaloAlto {
		return fw, err
	}
	cfg := fw.Config()
	if (s.readVersion || *s.version != "") && cfg.Version != *s.version {
		return nil, ErrDrift
	}
	*s.version, s.readVersion = cfg.Version, true
	if s.unversioned && cfg.Version != "" {
		cfg.Version = ""
		s.normalized, err = firemon.Compile(cfg)
	}
	return s.normalized, err
}

func (s *readSession) Write(ctx context.Context, cmd change.Command) error {
	if s.candidateBody == nil {
		return s.Session.Write(ctx, cmd)
	}
	if cmd.Text != "commit" || s.transaction == nil {
		return errors.New("deploy: unexpected candidate transaction boundary")
	}
	return s.transaction.Commit(ctx, s.candidateBody)
}

func (s *readSession) lockCandidate(ctx context.Context) error {
	guarded, ok := s.Session.(GuardedCandidateSession)
	if !ok {
		return failure.Wrap(failure.CodeUnsupported, "deploy: acquire candidate isolation", ErrCandidateIsolation).Because("candidate_isolation_unavailable")
	}
	tx, err := guarded.LockCandidate(ctx)
	s.transaction = tx
	if err != nil {
		return fmt.Errorf("deploy: acquiring device candidate isolation: %w", err)
	}
	if tx == nil {
		return failure.New(failure.CodeProtocol, "deploy: acquire candidate isolation").Because("missing_candidate_transaction")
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
	t := &readSession{Session: s, unversioned: unversioned, version: &r.LiveVersion}
	candidate, _, _ := s.CommitState()
	if candidate != (p.target.Platform == firemon.VendorPaloAlto.PlatformKey()) {
		return nil, errors.New("deploy: transaction mode differs from reviewed platform")
	}
	if !candidate {
		return t, nil
	}
	n := len(p.commands) - 1
	if n < 1 || p.commands[n].Text != "commit" {
		return nil, errors.New("deploy: native batch requires reviewed commands and a final commit")
	}
	body := make([]string, n)
	for i, cmd := range p.commands[:n] {
		body[i] = cmd.Text
	}
	t.candidateBody = body
	p.nativeCommit, r.NativeCommit = true, true
	return t, nil
}
