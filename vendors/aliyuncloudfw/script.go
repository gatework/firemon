package aliyuncloudfw

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/gatework/firemon/traffic"
)

func quote(s string) string { b, _ := json.Marshal(s); return string(b) }
func atom(s string) string {
	if s == "" {
		return quote(s)
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("_.:/-*", r)) {
			return quote(s)
		}
	}
	return s
}

func addressLine(b *strings.Builder, label, typ, value string) {
	if typ == "net" {
		typ = "cidr"
	}
	text := atom(value)
	if typ == "group" {
		text = quote(value)
	}
	fmt.Fprintf(b, "  %s %s %s\n", label, atom(typ), text)
}

func serviceLine(b *strings.Builder, r Rule) {
	proto := strings.ToLower(r.Proto)
	switch {
	case r.DestPortType == "port" && r.DestPortGroup == "":
		if p, err := traffic.ParsePortRange(strings.ReplaceAll(r.DestPort, "/", "-")); err == nil {
			line(b, "service", proto, p.String())
			return
		}
	case r.DestPortType == "group" && r.DestPort == "":
		fmt.Fprintf(b, "  service %s group %s\n", atom(proto), quote(r.DestPortGroup))
		return
	case proto == "icmp" && r.DestPort == "" && r.DestPortGroup == "" && r.DestPortType == "":
		line(b, "service", "icmp")
		return
	}
	line(b, "service", "provider", r.Proto, r.DestPortType, r.DestPort, r.DestPortGroup)
}

func line(b *strings.Builder, key string, values ...string) {
	b.WriteString("  ")
	b.WriteString(key)
	for _, v := range values {
		b.WriteByte(' ')
		b.WriteString(atom(v))
	}
	b.WriteByte('\n')
}

func ruleFields(b *strings.Builder, r Rule) {
	if r.Description != "" {
		line(b, "description", r.Description)
	}
	addressLine(b, "source", r.SourceType, r.Source)
	addressLine(b, "destination", r.DestinationType, r.Destination)
	serviceLine(b, r)
	if len(r.Applications) == 1 && strings.EqualFold(r.Applications[0], "ANY") {
		line(b, "applications", "any")
	} else if len(r.Applications) > 0 {
		line(b, "applications", r.Applications...)
	}
	line(b, "action", r.Action)
	switch r.Release {
	case "true":
		line(b, "enabled", "yes")
	case "false":
		line(b, "enabled", "no")
	default:
		line(b, "enabled", "provider", r.Release)
	}
	if r.RepeatType != "" {
		if strings.EqualFold(r.RepeatType, "Permanent") {
			line(b, "schedule", "permanent")
		} else {
			line(b, "schedule", r.RepeatType)
		}
	}
	if r.StartTime != 0 || r.EndTime != 0 {
		line(b, "validity", strconv.FormatInt(r.StartTime, 10), strconv.FormatInt(r.EndTime, 10))
	}
	if r.RepeatStartTime != "" || r.RepeatEndTime != "" {
		line(b, "repeat-window", r.RepeatStartTime, r.RepeatEndTime)
	}
	if len(r.RepeatDays) > 0 {
		var days []string
		for _, day := range r.RepeatDays {
			days = append(days, strconv.FormatInt(day, 10))
		}
		line(b, "repeat-days", days...)
	}
	if r.DomainResolveType != "" {
		line(b, "domain-mode", r.DomainResolveType)
	}
	if len(r.Unsupported) > 0 {
		line(b, "unresolved", r.Unsupported...)
	}
}
func parseValidity(r *Rule, v []string) error {
	var err error
	r.StartTime, err = strconv.ParseInt(v[0], 10, 64)
	if err != nil {
		return err
	}
	r.EndTime, err = strconv.ParseInt(v[1], 10, 64)
	return err
}

func bookFields(b *strings.Builder, book Book) {
	line(b, "name", book.Name)
	line(b, "type", book.Type)
	if book.Description != "" {
		line(b, "description", book.Description)
	}
	for _, member := range book.Members {
		line(b, "member", member)
	}
	if book.Dynamic {
		line(b, "dynamic", "true")
	}
}

// RenderRule displays one observed provider rule as a virtual firewall stanza.
func RenderRule(r Rule) string {
	var b strings.Builder
	fmt.Fprintf(&b, "policy uuid %s priority %d\n", quote(r.UUID), r.Order)
	ruleFields(&b, r)
	b.WriteString("end")
	return b.String()
}

// RenderBook displays the referenced address or port book before the rule.
func RenderBook(book Book) string {
	var b strings.Builder
	fmt.Fprintf(&b, "book uuid %s\n", quote(book.UUID))
	bookFields(&b, book)
	b.WriteString("end")
	return b.String()
}

// RenderScript writes a deterministic, editable Firemon virtual script.
func RenderScript(script Script) (string, error) {
	if err := script.Target.Validate(); err != nil {
		return "", err
	}
	var b strings.Builder
	t := script.Target
	b.WriteString("firemon-cloudfw 1\n")
	fmt.Fprintf(&b, "target %s account %s region %s boundary %s resource %s direction %s ip-version %s\n", quote(t.ID), quote(t.AccountID), quote(t.Region), quote(t.Boundary), quote(t.ResourceID), quote(t.Direction), quote(t.IPVersion))
	for _, op := range script.Operations {
		if err := op.validateBody(); err != nil {
			return "", err
		}
		id := reference(op.UUID)
		if op.Verb == "create" {
			id = "as " + op.Ref
		}
		fmt.Fprintf(&b, "\n%s %s %s", op.Verb, op.Kind, id)
		if op.Before != "" {
			fmt.Fprintf(&b, " before %s", reference(op.Before))
		}
		b.WriteByte('\n')
		if op.Rule != nil {
			ruleFields(&b, *op.Rule)
		}
		if op.Book != nil {
			bookFields(&b, *op.Book)
		}
		b.WriteString("end\n")
	}
	return b.String(), nil
}

func reference(id string) string {
	if ref, ok := strings.CutPrefix(id, "$"); ok {
		return "ref " + atom(ref)
	}
	return "uuid " + quote(id)
}
