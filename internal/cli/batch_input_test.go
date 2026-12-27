package cli

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
)

func TestTicketInputLimits(t *testing.T) {
	t.Parallel()
	const row = "A,10.0.0.1,192.0.2.7,443\n"
	for _, tc := range []struct {
		name string
		data string
		want int
	}{
		{"ticket limit", "ticket,src,dst,service\n# note\n\n" + strings.Repeat(row, 1024), 1024},
		{"ticket is a real ID", "ticket,10.0.0.1,192.0.2.7,443\n" + row, 2},
		{"swapped endpoints", "ticket,dst,src,service\n" + row, 0},
		{"application in description column", "工单,源,目的,服务,源区域,目的区域,有效期,应用\n" + row, 0},
		{"extra ticket", strings.Repeat(row, 1025), 0},
		{"byte limit", row + strings.Repeat("#", 4<<20-len(row)), 1},
		{"extra byte after valid data", row + strings.Repeat("#", 4<<20-len(row)+1), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "tickets.csv")
			if err := os.WriteFile(path, []byte(tc.data), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := readTickets(t.Context(), path)
			_, usage := errors.AsType[*usageError](err)
			if len(got) != tc.want || usage != (tc.want == 0) || tc.want > 0 && err != nil {
				t.Fatalf("read %d tickets, error %v", len(got), err)
			}
		})
	}
}

func TestBatchDNSBudgetAcrossTickets(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		var d searchDNS
		d.resolver.Lookup = func(ctx context.Context, family, host string) ([]netip.Addr, error) {
			if family == "ip6" {
				return nil, &net.DNSError{IsNotFound: true}
			}
			calls.Add(1)
			if host == "ok.test" {
				time.Sleep(2 * time.Second)
				return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}
		start := time.Now()
		first := d.resolve(t.Context(), []string{"ok.test"})
		second := d.resolve(t.Context(), []string{"slow.test"})
		third := d.resolve(t.Context(), []string{"ok.test", "later.test", "slow.test"})
		if elapsed := time.Since(start); elapsed != 5*time.Second || calls.Load() != 2 ||
			len(first["ok.test"]) != 1 || len(second) != 0 || len(third) != 1 || len(third["ok.test"]) != 1 {
			t.Fatalf("elapsed %v, calls %d, answers %v %v %v", elapsed, calls.Load(), first, second, third)
		}
	})
}

func TestSearchPartialDNSPreservesSuccessfulTargets(t *testing.T) {
	t.Parallel()
	fw, err := firemon.Compile(accessScopeConfig())
	if err != nil {
		t.Fatal(err)
	}
	inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: fw}}, inventory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	o := &options{}
	o.dns.resolver.Lookup = func(_ context.Context, family, host string) ([]netip.Addr, error) {
		if family == "ip6" {
			return nil, &net.DNSError{IsNotFound: true}
		}
		if host == "ok.test" {
			return []netip.Addr{netip.MustParseAddr("203.0.113.8")}, nil
		}
		return nil, errors.New("missing answer")
	}
	flags := checkFlags{src: "10.1.0.10", dst: "ok.test,missing.test,*.example.org", service: "tcp/443", resolve: true}
	for _, plan := range []bool{false, true} {
		flags.plan = plan
		a, err := o.answer(cmd, flags, inv, nil, clusterFirewalls(inv), intake.Options{})
		if err != nil {
			t.Fatal(err)
		}
		r := a.rep
		if r.Verdict != query.VerdictIndeterminate || r.Disposition != access.ReviewRequired || !errors.Is(r.exit(), errUndecided) ||
			len(r.UnlocatedDomains) != 1 || r.UnlocatedDomains[0].Domain != "missing.test" ||
			len(r.PendingScopes) != 1 || r.PendingScopes[0].Domain != "missing.test" || len(r.Request.Resolved["ok.test"]) != 1 {
			t.Fatalf("design=%t: %v %v, gaps %+v, pending %+v", plan, r.Verdict, r.Disposition, r.UnlocatedDomains, r.PendingScopes)
		}
	}
	flags.resolve, flags.plan = false, false
	a, err := o.answer(cmd, flags, inv, nil, clusterFirewalls(inv), intake.Options{})
	if err != nil || a.rep.Verdict != query.VerdictAllowed {
		t.Fatalf("symbolic query: %v, %v", a.rep.Verdict, err)
	}
}

func TestTicketInputCancellationAndPhysicalOrder(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "tickets.csv")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := readTickets(ctx, path); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatalf("canceled input: %v %v", got, err)
	}
	const rows = "\uFEFF工单号,源,目的,服务\r\n# comment\r\nZ,src,dst,22,,,,\"first\nsecond\"\n\nA,src,dst,443\n"
	if err := os.WriteFile(path, []byte(rows), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readTickets(t.Context(), path)
	if err != nil || len(got) != 2 || got[0].Line != 3 || got[1].Line != 6 || got[0].ID != "Z" || got[1].ID != "A" || got[0].Description != "first\nsecond" {
		t.Fatalf("physical row order: %v %v", got, err)
	}
}
