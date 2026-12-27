package dns_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gatework/firemon/adapter/dns"
)

func TestResolver_Resolve(t *testing.T) {
	t.Parallel()
	r := dns.Resolver{Lookup: func(_ context.Context, family, host string) ([]netip.Addr, error) {
		if family == "ip6" {
			return nil, &net.DNSError{IsNotFound: true}
		}
		if host == "a.example.com" {
			return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
		}
		return nil, errors.New("no such host")
	}, MaxNames: 2}
	got := r.Resolve(t.Context(), []string{"*.example.com", "a.example.com", "missing.test", "late.test"})
	if len(got) != 1 || got["a.example.com"][0].String() != "192.0.2.1" {
		t.Fatalf("got %v", got)
	}
}

func TestResolverDistinctNamesAndPartialAnswers(t *testing.T) {
	t.Parallel()
	calls := make(map[string]int)
	var mu sync.Mutex
	ip := netip.MustParseAddr("192.0.2.1")
	r := dns.Resolver{MaxNames: 3, Lookup: func(_ context.Context, family, host string) ([]netip.Addr, error) {
		if family == "ip6" {
			return nil, &net.DNSError{IsNotFound: true}
		}
		mu.Lock()
		calls[host]++
		mu.Unlock()
		if host == "bad.test" {
			return []netip.Addr{ip}, errors.New("incomplete answer")
		}
		return []netip.Addr{ip}, nil
	}}
	got := r.Resolve(t.Context(), []string{"*.test", "a.test", "A.test", "bad.test", "a.test", "b.test", "late.test"})
	if len(calls) != 3 || calls["a.test"] != 1 || calls["b.test"] != 1 || calls["bad.test"] != 1 {
		t.Errorf("lookups %v", calls)
	}
	if len(got) != 3 || len(got["a.test"]) != 1 || len(got["A.test"]) != 1 || len(got["b.test"]) != 1 {
		t.Errorf("partial answers %v", got)
	}
}

func TestResolverRejectsIncompleteAddresses(t *testing.T) {
	t.Parallel()
	r := dns.Resolver{Lookup: func(_ context.Context, _, host string) ([]netip.Addr, error) {
		var bad netip.Addr
		if host == "scoped.test" {
			bad = netip.MustParseAddr("fe80::1%eth0")
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.1"), bad}, nil
	}}
	if got := r.Resolve(t.Context(), []string{"invalid.test", "scoped.test"}); len(got) != 0 {
		t.Errorf("partial answers %v", got)
	}
}

func TestResolverSharedDeadline(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		r := dns.Resolver{Lookup: func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
			calls.Add(1)
			<-ctx.Done()
			return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
		}}
		start := time.Now()
		got := r.Resolve(t.Context(), []string{"a.test", "b.test", "c.test", "d.test", "e.test", "f.test"})
		if elapsed := time.Since(start); elapsed != 5*time.Second || calls.Load() != 4 || len(got) != 0 {
			t.Fatalf("elapsed %v, calls %d, late answers %v", elapsed, calls.Load(), got)
		}
	})
}

func TestResolverCanceled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r := dns.Resolver{Lookup: func(context.Context, string, string) ([]netip.Addr, error) {
		cancel()
		return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
	}}
	if got := r.Resolve(ctx, []string{"a.test", "b.test", "c.test"}); len(got) != 0 {
		t.Fatalf("answers after cancellation: %v", got)
	}
}
