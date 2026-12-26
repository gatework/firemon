// Package dns resolves destination domain names for domain-based policy
// queries with the system resolver, bounded in time and number of names.
// Wildcard patterns are not resolvable and are left out.
package dns

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultMaxNames bounds the distinct concrete names in one request.
	DefaultMaxNames = 32
	// DefaultTotalTimeout bounds DNS work across those names.
	DefaultTotalTimeout = 5 * time.Second
	maxWorkers          = 4
)

// Resolver looks names up. The zero value uses net.DefaultResolver, up to
// four concurrent lookups, five seconds overall and at most 32 distinct
// concrete names. A custom Lookup must honor cancellation and be safe for
// concurrent use.
type Resolver struct {
	Lookup       func(ctx context.Context, network, host string) ([]netip.Addr, error)
	Timeout      time.Duration // per name, default five seconds
	TotalTimeout time.Duration // shared by all names
	MaxNames     int
}

// Resolve returns complete answers under their original request spellings.
// Failed, late or over-budget names are absent and must remain unresolved.
func (r Resolver) Resolve(ctx context.Context, names []string) map[string][]netip.Addr {
	if r.TotalTimeout <= 0 {
		r.TotalTimeout = DefaultTotalTimeout
	}
	if r.MaxNames <= 0 {
		r.MaxNames = DefaultMaxNames
	}
	ctx, cancel := context.WithTimeout(ctx, r.TotalTimeout)
	defer cancel()

	index := make(map[string]int)
	var hosts []string
	for _, name := range names {
		if expired(ctx) || len(hosts) == r.MaxNames {
			break
		}
		key := strings.ToLower(name)
		if _, seen := index[key]; seen || name == "" || strings.Contains(name, "*") {
			continue
		}
		index[key] = len(hosts)
		hosts = append(hosts, name)
	}

	answers := r.resolveAll(ctx, hosts)
	out := make(map[string][]netip.Addr)
	if len(answers) == 0 {
		return out
	}
	for _, name := range names {
		if i, ok := index[strings.ToLower(name)]; ok && len(answers[i]) > 0 {
			out[name] = answers[i]
		}
	}
	return out
}

// Each worker owns one result slot at a time. The caller joins workers
// before publishing answers, including on cancellation.
func (r Resolver) resolveAll(ctx context.Context, hosts []string) [][]netip.Addr {
	if r.Lookup == nil {
		r.Lookup = net.DefaultResolver.LookupNetIP
	}
	if r.Timeout <= 0 {
		r.Timeout = 5 * time.Second
	}
	answers := make([][]netip.Addr, len(hosts))
	queue := make(chan int, len(hosts))
	for i := range hosts {
		queue <- i
	}
	close(queue)
	var wg sync.WaitGroup
	for range min(maxWorkers, len(hosts)) {
		wg.Go(func() {
			for i := range queue {
				if expired(ctx) {
					return
				}
				call, cancel := context.WithTimeout(ctx, r.Timeout)
				addrs, err := r.Lookup(call, "ip", hosts[i])
				if err == nil && !expired(call) && !slices.ContainsFunc(addrs, func(a netip.Addr) bool {
					return !a.IsValid() || a.Zone() != ""
				}) {
					answers[i] = addrs
				}
				cancel()
			}
		})
	}
	wg.Wait()
	return answers
}

// A per-name timer and the shared deadline can fire at the same instant.
// Do not start another lookup while the shared timer is still being delivered.
func expired(ctx context.Context) bool {
	deadline, ok := ctx.Deadline()
	return ctx.Err() != nil || ok && !time.Now().Before(deadline)
}
