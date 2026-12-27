package netconnector

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/connectortest"
	"github.com/gatework/net-connector/driver"
	"github.com/gatework/net-connector/terminal"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/credential"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/secret"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/platform"
)

type lockProbe struct {
	checks                      platform.CandidateChecks
	listings                    map[string]string
	preflight, calls            []driver.SharedLock
	batches                     [][]change.Command
	denyLocks, lostReply, stuck bool
	receipt                     terminal.Receipt
	commitErr                   error
}

func newLockProbe(t *testing.T) (*lockProbe, *candidateTransaction) {
	t.Helper()
	checks, ok := platform.CandidateFor(firemon.VendorPaloAlto)
	if !ok {
		t.Fatal("missing PAN-OS checks")
	}
	p := &lockProbe{checks: checks, listings: map[string]string{
		checks.SystemInfo: "sw-version: 11.2.1\nmulti-vsys: off",
	}, receipt: terminal.Receipt{Evidence: "commit_ok"}}
	return p, &candidateTransaction{cli: p, checks: checks, token: "fixture-token"}
}

func (*lockProbe) Prompt() string { return "admin@device>" }
func (p *lockProbe) Show(_ context.Context, command string) (string, error) {
	return p.listings[command], nil
}
func (*lockProbe) PreflightSharedCommit(context.Context, []change.Command) error { return nil }
func (p *lockProbe) PreflightSharedLocks(_ context.Context, actions []driver.SharedLock) error {
	p.preflight = slices.Clone(actions)
	if p.denyLocks {
		return errors.New("unsupported release")
	}
	return nil
}
func (p *lockProbe) LockShared(_ context.Context, lock driver.SharedLock) error {
	p.calls = append(p.calls, lock)
	switch lock.Action {
	case driver.AcquireConfigLock:
		p.listings[p.checks.ConfigLocks] = "admin active " + lock.Token
	case driver.AcquireCommitLock:
		p.listings[p.checks.CommitLocks] = "admin active " + lock.Token
		if p.lostReply {
			return errors.New("lost lock reply")
		}
	case driver.ReleaseConfigLock:
		delete(p.listings, p.checks.ConfigLocks)
	case driver.ReleaseCommitLock:
		if !p.stuck {
			delete(p.listings, p.checks.CommitLocks)
		}
	}
	return nil
}
func (p *lockProbe) CommitShared(_ context.Context, body []change.Command) (terminal.Receipt, error) {
	p.batches = append(p.batches, slices.Clone(body))
	return p.receipt, p.commitErr
}

func TestSharedCandidateBindsBatchAndRetainsEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                 string
		missing, interrupted bool
	}{{"verified", false, false}, {"missing evidence", true, false}, {"cleanup failed", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, tx := newLockProbe(t)
			if tc.missing {
				p.receipt = terminal.Receipt{}
			}
			if tc.interrupted {
				p.commitErr = errors.New("failed after commit")
			}
			body := []change.Command{{Text: "set a b"}}
			if err := tx.acquire(t.Context(), body); err != nil {
				t.Fatal(err)
			}
			body[0].Text = "set something else"
			err := tx.Commit(t.Context())
			if (err != nil) != (tc.missing || tc.interrupted) || !tx.attempted || tx.confirmed == tc.missing {
				t.Fatalf("attempted=%t, confirmed=%t, err=%v", tx.attempted, tx.confirmed, err)
			}
			if !errors.Is(tx.Commit(t.Context()), deploy.ErrCandidateIsolation) || len(p.batches) != 1 || len(p.batches[0]) != 1 || p.batches[0][0].Text != "set a b" {
				t.Fatalf("submitted %+v", p.batches)
			}
			if err := tx.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			if tx.Close(t.Context()) != nil || len(p.calls) != 4 || !slices.Equal(p.calls, p.preflight) || p.calls[2].Admin != "admin" {
				t.Fatalf("bad lock sequence: %v", p.calls)
			}
		})
	}
}

func TestSharedCandidateStopsOnLostOwnershipOrDirtyDiff(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		reason   string
		releases []driver.LockAction
	}{
		{"dirty", "candidate_dirty", []driver.LockAction{driver.ReleaseCommitLock, driver.ReleaseConfigLock}},
		{"lost config lock", "candidate_lock_not_owned", []driver.LockAction{driver.ReleaseCommitLock}},
		{"lost commit lock", "candidate_lock_not_owned", []driver.LockAction{driver.ReleaseConfigLock}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, tx := newLockProbe(t)
			if err := tx.acquire(t.Context(), []change.Command{{Text: "set a b"}}); err != nil {
				t.Fatal(err)
			}
			if err := tx.CheckClean(t.Context()); err != nil {
				t.Fatal(err)
			}
			switch tc.name {
			case "dirty":
				p.listings[p.checks.Diff] = "unrelated change"
			case "lost config lock":
				p.listings[p.checks.ConfigLocks] = "admin another-session"
			case "lost commit lock":
				p.listings[p.checks.CommitLocks] = "other another-session"
			}
			if err := tx.Commit(t.Context()); failure.Reason(err) != tc.reason || tx.attempted || len(p.batches) != 0 {
				t.Fatalf("invalid commit attempt, err=%v", err)
			}
			if err := tx.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			var got []driver.LockAction
			for _, l := range p.calls[2:] {
				got = append(got, l.Action)
			}
			if !slices.Equal(got, tc.releases) {
				t.Fatalf("released %v, want %v", got, tc.releases)
			}
		})
	}
}

func TestSharedCandidatePartialLockFailure(t *testing.T) {
	t.Parallel()
	p, tx := newLockProbe(t)
	p.denyLocks = true
	body := []change.Command{{Text: "set a b"}}
	if tx.acquire(t.Context(), body) == nil || tx.Close(t.Context()) != nil || len(p.calls) != 0 {
		t.Fatal("touched locks before release preflight")
	}
	p, tx = newLockProbe(t)
	p.lostReply = true
	p.stuck = true
	if tx.acquire(t.Context(), body) == nil || tx.CheckClean(t.Context()) == nil {
		t.Fatal("accepted unconfirmed lock")
	}
	if err := tx.Close(t.Context()); failure.Reason(err) != "candidate_lock_not_released" || len(p.calls) != 4 || !slices.Equal(p.calls, p.preflight) {
		t.Fatalf("cleanup %v, err=%v", p.calls, err)
	}
}

// Exercise the real driver, prompt handling, read-only probes and commit
// signatures over an in-memory duplex connection.
func TestSharedCandidateDriver(t *testing.T) {
	t.Parallel()
	const op = "\r\nadmin@fw(active)> "
	const conf = "\r\n[edit]\r\nadmin@fw(active)# "
	const edit = "set deviceconfig system hostname fw"
	const token = "firemon-lock-test"
	const ours = "admin active " + token + op
	steps := []connectortest.Step{
		connectortest.Send(op), connectortest.Reply("set cli pager off\n", op),
		connectortest.Reply("show system info\n", "sw-version: 11.2.1\r\nmulti-vsys: off"+op),
		connectortest.Reply("request config-lock add comment "+token+"\n", op),
		connectortest.Reply("show config-locks\n", ours),
		connectortest.Reply("request commit-lock add comment "+token+"\n", op),
		connectortest.Reply("show commit-locks\n", ours),
		connectortest.Reply("show config diff\n", op),
		connectortest.Reply("show config-locks\n", ours),
		connectortest.Reply("show commit-locks\n", ours),
		connectortest.Reply("configure\n", conf), connectortest.Reply(edit+"\n", conf),
		connectortest.Reply("commit\n", "Configuration committed successfully"+conf),
		connectortest.Reply("exit\n", op),
		connectortest.Reply("show commit-locks\n", ours),
		connectortest.Reply("request commit-lock remove admin admin\n", op),
		connectortest.Reply("show commit-locks\n", op),
		connectortest.Reply("show config-locks\n", ours),
		connectortest.Reply("request config-lock remove\n", op),
		connectortest.Reply("show config-locks\n", op),
		connectortest.Hangup("exit\n"),
	}
	c, err := New(firemon.VendorPaloAlto, "192.0.2.1", connectortest.NewDialer(t, steps), credential.Static{Username: "admin", Password: secret.New("fixture")}, 0, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.dev.Name = "fw"
	err = c.with(t.Context(), func(ctx context.Context, s *connector.Session) error {
		checks, _ := platform.CandidateFor(c.vendor)
		tx := &candidateTransaction{cli: s, checks: checks, token: token}
		if err := tx.acquire(ctx, change.Commands(edit)); err != nil {
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		if !tx.confirmed {
			t.Error("no affirmative commit evidence")
		}
		return tx.Close(ctx)
	})
	if err != nil {
		t.Fatal(err)
	}
}
