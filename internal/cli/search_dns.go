package cli

import (
	"context"
	"maps"
	"net/netip"
	"strings"
	"time"

	"github.com/gatework/firemon/adapter/dns"
)

// searchDNS shares one bounded set of answers across the serial tickets
// of a command. Only time spent resolving counts against the DNS budget.
type searchDNS struct {
	resolver dns.Resolver
	answers  map[string][]netip.Addr
	spent    time.Duration
}

// Intake has canonicalized the names. Cache failures as well as successes
// so repeated tickets do not retry or see different answers.
func (d *searchDNS) resolve(ctx context.Context, names []string) map[string][]netip.Addr {
	if d.answers == nil {
		d.answers = make(map[string][]netip.Addr)
	}
	var pending []string
	for _, name := range names {
		if len(d.answers) >= dns.DefaultMaxNames || ctx.Err() != nil {
			break
		}
		if _, seen := d.answers[name]; !seen && !strings.Contains(name, "*") {
			d.answers[name] = nil
			pending = append(pending, name)
		}
	}
	if len(pending) > 0 && d.spent < dns.DefaultTotalTimeout {
		start := time.Now()
		r := d.resolver
		r.TotalTimeout = dns.DefaultTotalTimeout - d.spent
		maps.Copy(d.answers, r.Resolve(ctx, pending))
		d.spent += time.Since(start)
	}
	// A ticket's report must not include DNS evidence for another ticket.
	out := make(map[string][]netip.Addr)
	for _, name := range names {
		if addresses := d.answers[name]; len(addresses) > 0 {
			out[name] = addresses
		}
	}
	return out
}
