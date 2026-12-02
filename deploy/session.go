package deploy

import (
	"context"
	"errors"

	"github.com/gatework/firemon"
	"github.com/gatework/netops/change"
)

// CandidateSession acknowledges an entire native candidate transaction at once.
type CandidateSession interface {
	Commit(ctx context.Context, lines []string) error
}

type readSession struct {
	Session
	unversioned     bool
	version         *string
	readVersion     bool
	commit          func(context.Context) error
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
	if s.commit == nil {
		return s.Session.Write(ctx, cmd)
	}
	if cmd.Text != "commit" {
		return errors.New("deploy: unexpected candidate transaction boundary")
	}
	return s.commit(ctx)
}

func (p *checkedPlan) transport(s Session, unversioned bool, r *Receipt) (*readSession, error) {
	t := &readSession{Session: s, unversioned: unversioned, version: &r.LiveVersion}
	candidate, _, _ := s.CommitState()
	batch, native := s.(CandidateSession)
	if candidate != (p.target.Platform == firemon.VendorPaloAlto.PlatformKey()) {
		return nil, errors.New("deploy: transaction mode differs from reviewed platform")
	}
	if !candidate {
		return t, nil
	}
	if !native {
		return nil, errors.New("deploy: candidate session cannot submit a native transaction")
	}
	n := len(p.commands) - 1
	if n < 1 || p.commands[n].Text != "commit" {
		return nil, errors.New("deploy: native batch requires reviewed commands and a final commit")
	}
	body := make([]string, n)
	for i, cmd := range p.commands[:n] {
		body[i] = cmd.Text
	}
	t.commit = func(ctx context.Context) error { return batch.Commit(ctx, body) }
	p.nativeCommit, r.NativeCommit = true, true
	return t, nil
}
