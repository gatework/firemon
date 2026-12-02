package cli

import (
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/inventory"
)

// untilTime reads --until in the device time zone: a day means its end
// (23:59), a minute that minute. It must lie in the future.
func (o *options) untilTime(text string, firewalls map[string]*firemon.Firewall, crossings []inventory.Crossing) (time.Time, error) {
	if text == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, text)
	if err != nil {
		loc, err := deadlineZone(o.timezone, firewalls, crossings)
		if err != nil {
			return time.Time{}, err
		}
		t, err = parseLocalDeadline(text, loc)
		if err != nil {
			return time.Time{}, err
		}
	}
	now := time.Now
	if o.deps.Now != nil {
		now = o.deps.Now
	}
	if !t.After(now()) {
		return time.Time{}, &usageError{fmt.Errorf("--until %s 已经过去", t.Format("2006-01-02 15:04"))}
	}
	return t, nil
}

// deadlineZone uses the devices' shared clock. When a ticket covers multiple
// time zones, the operator's chosen zone defines a single expiry instant.
func deadlineZone(operatorZone string, firewalls map[string]*firemon.Firewall, crossings []inventory.Crossing) (*time.Location, error) {
	var targets []*firemon.Firewall
	if len(crossings) == 0 {
		targets = slices.Collect(maps.Values(firewalls))
	} else {
		for _, crossing := range crossings {
			targets = append(targets, firewalls[crossing.Cluster])
		}
	}
	if len(targets) > 0 {
		loc := targets[0].Location()
		differentZone := func(fw *firemon.Firewall) bool { return fw.Location().String() != loc.String() }
		if !slices.ContainsFunc(targets[1:], differentZone) {
			return loc, nil
		}
	}
	return time.LoadLocation(operatorZone)
}

func parseLocalDeadline(text string, loc *time.Location) (time.Time, error) {
	for _, layout := range []string{"2006-01-02T15:04", "2006-01-02 15:04"} {
		if t, err := time.ParseInLocation(layout, text, loc); err == nil {
			return t, nil
		}
	}
	day, err := time.ParseInLocation(time.DateOnly, text, loc)
	if err != nil {
		return time.Time{}, &usageError{fmt.Errorf("--until %q 不是有效的本地日期或时刻，请用日期或带偏移量的 RFC 3339 时刻", text)}
	}
	return time.Date(day.Year(), day.Month(), day.Day(), 23, 59, 0, 0, loc), nil
}
