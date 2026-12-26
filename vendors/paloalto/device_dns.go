package paloalto

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// DeviceDNSCommand reads the firewall's FQDN object table without refreshing it.
const DeviceDNSCommand = "show dns-proxy fqdn all"

// ErrNoRemainingTTL identifies an output variant without usable expiry evidence.
var ErrNoRemainingTTL = errors.New("paloalto: FQDN table lacks an explicit remaining TTL column")

var (
	fqdnScope  = regexp.MustCompile(`^VSYS : ([A-Za-z0-9_.-]+) \(using .+ dnsproxy object\)$`)
	fqdnObject = regexp.MustCompile(`^([^ ]+) \(Objectname .+\):$`)
	fqdnLabel  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
)

// ParseDeviceDNS accepts the detailed FQDN table with explicit VSYS
// headings, object names and a remaining lifetime per address. Some
// versions return only addresses or a total TTL. Neither establishes an
// expiry, and a DNS proxy's general cache does not prove object membership.
func ParseDeviceDNS(raw, virtualSystem string, observedAt time.Time) ([]firemon.DeviceDNSRecord, error) {
	scope := cmp.Or(virtualSystem, "vsys1")
	if observedAt.IsZero() || !hitScopeName.MatchString(scope) || strings.EqualFold(scope, "shared") {
		return nil, errors.New("paloalto: invalid FQDN observation scope or time")
	}
	table := fqdnTable{target: scope, at: observedAt, records: make(map[string]firemon.DeviceDNSRecord)}
	var header, number int
	for line := range strings.Lines(raw) {
		number++
		line = strings.Join(strings.Fields(line), " ")
		if line == "" {
			continue
		}
		if strings.Contains(line, "--More--") || strings.ContainsAny(line, "\x00\x1b") {
			return nil, errors.New("paloalto: incomplete or paginated FQDN table")
		}
		if header < 4 {
			if err := fqdnHeader(header, line); err != nil {
				return nil, err
			}
			header++
			continue
		}
		if err := table.read(line); err != nil {
			return nil, fmt.Errorf("paloalto: FQDN table line %d: %w", number, err)
		}
	}
	if err := table.finish(); err != nil {
		return nil, fmt.Errorf("paloalto: incomplete FQDN table: %w", err)
	}
	if len(table.records) == 0 {
		return nil, errors.New("paloalto: no scoped FQDN observations")
	}
	out := make([]firemon.DeviceDNSRecord, 0, len(table.records))
	for _, name := range slices.Sorted(maps.Keys(table.records)) {
		out = append(out, table.records[name])
	}
	return out, nil
}

func fqdnHeader(i int, line string) error {
	switch i {
	case 0:
		// Check the native timestamp's syntax only. Its time zone and
		// skew are unknown, so expiry is anchored to our observation.
		for _, prefix := range []string{"FQDN Table : Request time ", "FQDN Table : Last Request time "} {
			if stamp, ok := strings.CutPrefix(line, prefix); ok {
				for _, layout := range []string{time.ANSIC, time.DateTime} {
					if _, err := time.Parse(layout, stamp); err == nil {
						return nil
					}
				}
			}
		}
	case 1, 3:
		if len(line) >= 8 && strings.Trim(line, "-") == "" {
			return nil
		}
	case 2:
		if line == "IP Address Remaining TTL Secs Since Refreshed" {
			return nil
		}
		return ErrNoRemainingTTL
	}
	return errors.New("paloalto: unsupported FQDN table header")
}

type fqdnTable struct {
	target, scope string
	at            time.Time
	current       firemon.DeviceDNSRecord
	records       map[string]firemon.DeviceDNSRecord
}

func (t *fqdnTable) read(line string) error {
	if m := fqdnScope.FindStringSubmatch(line); m != nil {
		if err := t.finish(); err != nil {
			return err
		}
		t.scope = m[1]
		return nil
	}
	if t.scope == "" || strings.HasPrefix(line, "VSYS ") {
		return errors.New("missing or ambiguous virtual system")
	}
	if t.scope != t.target {
		return nil
	}
	if m := fqdnObject.FindStringSubmatch(line); m != nil {
		if err := t.finish(); err != nil {
			return err
		}
		name := strings.TrimSuffix(m[1], ".")
		if len(name) > 253 {
			return errors.New("invalid FQDN")
		}
		for label := range strings.SplitSeq(name, ".") {
			if !fqdnLabel.MatchString(label) {
				return errors.New("invalid FQDN label")
			}
		}
		t.current = firemon.DeviceDNSRecord{Name: traffic.NormalizeDomain(name), ObservedAt: t.at}
		return nil
	}
	return t.address(line)
}

func (t *fqdnTable) address(line string) error {
	fields := strings.Fields(line)
	if t.current.Name == "" || len(fields) != 3 {
		return errors.New("incomplete FQDN record")
	}
	ip, ipErr := netip.ParseAddr(fields[0])
	ttl, ttlErr := strconv.ParseUint(fields[1], 10, 31)
	_, ageErr := strconv.ParseUint(fields[2], 10, 32)
	if ipErr != nil || ttlErr != nil || ageErr != nil || ttl == 0 {
		return errors.New("invalid or expired FQDN address")
	}
	t.current.Addresses = append(t.current.Addresses, ip.Unmap())
	// Once any address expires, this set no longer proves a complete answer.
	expiry := t.at.Add(time.Duration(ttl) * time.Second)
	if t.current.ExpiresAt.IsZero() || expiry.Before(t.current.ExpiresAt) {
		t.current.ExpiresAt = expiry
	}
	return nil
}

func (t *fqdnTable) finish() error {
	r := t.current
	if r.Name == "" {
		return nil
	}
	if !r.Valid() {
		return errors.New("invalid or incomplete FQDN answer")
	}
	slices.SortFunc(r.Addresses, netip.Addr.Compare)
	r.Addresses = slices.Compact(r.Addresses)
	if old, ok := t.records[r.Name]; ok {
		if !slices.Equal(old.Addresses, r.Addresses) {
			return errors.New("conflicting FQDN answers")
		}
		if old.ExpiresAt.Before(r.ExpiresAt) {
			r.ExpiresAt = old.ExpiresAt
		}
	}
	t.records[r.Name] = r
	t.current = firemon.DeviceDNSRecord{}
	return nil
}
