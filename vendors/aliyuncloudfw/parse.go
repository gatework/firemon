package aliyuncloudfw

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gatework/firemon/traffic"
)

// A script line is made of whitespace-separated words. JSON quoted strings
// carry whitespace and escapes; nothing is expanded or executed by a shell.
func words(line string) ([]string, error) {
	var out []string
	for line = strings.TrimSpace(line); line != ""; line = strings.TrimLeft(line, " \t") {
		if line[0] == '"' {
			dec := json.NewDecoder(strings.NewReader(line))
			var value string
			if err := dec.Decode(&value); err != nil {
				return nil, err
			}
			line = line[dec.InputOffset():]
			if line != "" && line[0] != ' ' && line[0] != '\t' {
				return nil, fmt.Errorf("expected whitespace after quoted value")
			}
			out = append(out, value)
		} else {
			n := strings.IndexAny(line, " \t")
			if n < 0 {
				n = len(line)
			}
			if strings.ContainsAny(line[:n], "\x00\"\r") {
				return nil, fmt.Errorf("invalid bare word")
			}
			out = append(out, line[:n])
			line = line[n:]
		}
	}
	return out, nil
}
func selectorType(s string) string {
	if s == "cidr" {
		return "net"
	}
	return s
}

func parseServiceField(r *Rule, v []string) error {
	if len(v) == 5 && v[0] == "provider" {
		r.Proto, r.DestPortType, r.DestPort, r.DestPortGroup = v[1], v[2], v[3], v[4]
		return nil
	}
	if len(v) == 0 {
		return fmt.Errorf("missing protocol")
	}
	r.Proto = strings.ToUpper(v[0])
	switch {
	case len(v) == 1 && r.Proto == "ICMP":
		return nil
	case len(v) == 3 && v[1] == "group":
		r.DestPortType, r.DestPortGroup = "group", v[2]
		return nil
	case len(v) == 2:
		p, err := traffic.ParsePortRange(v[1])
		if err != nil {
			return err
		}
		r.DestPortType = "port"
		r.DestPort = fmt.Sprintf("%d/%d", p.Low, p.High)
		return nil
	default:
		return fmt.Errorf("invalid service selector")
	}
}

func field(op *Operation, k string, v []string) error {
	if book := op.Book; book != nil && len(v) == 1 {
		return bookField(book, k, v[0])
	}
	r := op.Rule
	if r == nil {
		return fmt.Errorf("unexpected field %q", k)
	}
	switch {
	case k == "description" && len(v) == 1:
		r.Description = v[0]
	case k == "source" && len(v) == 2:
		r.SourceType, r.Source = selectorType(v[0]), v[1]
	case k == "destination" && len(v) == 2:
		r.DestinationType, r.Destination = selectorType(v[0]), v[1]
	case k == "service":
		return parseServiceField(r, v)
	case k == "action" && len(v) == 1:
		r.Action = v[0]
	case k == "enabled" && len(v) == 1 && v[0] == "yes":
		r.Release = "true"
	case k == "enabled" && len(v) == 1 && v[0] == "no":
		r.Release = "false"
	case k == "enabled" && len(v) == 2 && v[0] == "provider":
		r.Release = v[1]
	case k == "applications" && len(v) > 0:
		r.Applications = v
		if len(v) == 1 && v[0] == "any" {
			r.Applications = []string{"ANY"}
		}
	case k == "schedule" && len(v) == 1:
		r.RepeatType = v[0]
		if v[0] == "permanent" {
			r.RepeatType = "Permanent"
		}
	case k == "validity" && len(v) == 2:
		return parseValidity(r, v)
	case k == "repeat-window" && len(v) == 2:
		r.RepeatStartTime, r.RepeatEndTime = v[0], v[1]
	case k == "repeat-days" && len(v) > 0:
		for _, d := range v {
			day, err := strconv.ParseInt(d, 10, 64)
			if err != nil {
				return err
			}
			r.RepeatDays = append(r.RepeatDays, day)
		}
	case k == "domain-mode" && len(v) == 1:
		r.DomainResolveType = v[0]
	case k == "unresolved" && len(v) > 0:
		r.Unsupported = v
	default:
		return fmt.Errorf("unknown or malformed policy field %q", k)
	}
	return nil
}

func bookField(book *Book, k, value string) error {
	switch k {
	case "name":
		book.Name = value
	case "type":
		book.Type = value
	case "member":
		book.Members = append(book.Members, value)
	case "description":
		book.Description = value
	case "dynamic":
		if value != "true" {
			return fmt.Errorf("invalid dynamic flag")
		}
		book.Dynamic = true
	default:
		return fmt.Errorf("unknown book field %q", k)
	}
	return nil
}

// ParseScript reads virtual policy syntax only. The returned operations still
// require scope, simulation, exact-intent verification and baseline checks.
func ParseScript(text string) (Script, error) {
	if !utf8.ValidString(text) {
		return Script{}, fmt.Errorf("cloudfw: invalid UTF-8 in script")
	}
	if len(text) > 4<<20 {
		return Script{}, fmt.Errorf("cloudfw: script exceeds 4 MiB")
	}
	var p scriptParser
	n := 0
	for raw := range strings.SplitSeq(text, "\n") {
		n++
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		w, err := words(raw)
		if err == nil {
			err = p.consume(w)
		}
		if err != nil {
			return Script{}, fmt.Errorf("cloudfw: script line %d: %w", n, err)
		}
	}
	if p.header < 2 || p.op != nil {
		return Script{}, fmt.Errorf("cloudfw: incomplete script")
	}
	return p.script, nil
}

type scriptParser struct {
	script Script
	op     *Operation
	fields map[string]bool
	header int
}

func (p *scriptParser) consume(w []string) error {
	switch p.header {
	case 0:
		if len(w) != 2 || w[0] != "firemon-cloudfw" || w[1] != "1" {
			return fmt.Errorf("expected firemon-cloudfw 1")
		}
		p.header++
		return nil
	case 1:
		t, err := parseTarget(w)
		if err != nil {
			return err
		}
		p.script.Target = t
		p.header++
		return nil
	}
	if p.op == nil {
		op, err := parseOperation(w)
		if err != nil {
			return err
		}
		p.op = op
		p.fields = map[string]bool{}
		return nil
	}
	if len(w) == 1 && w[0] == "end" {
		return p.end()
	}
	if p.fields[w[0]] && !(p.op.Book != nil && w[0] == "member") {
		return fmt.Errorf("duplicate field %q", w[0])
	}
	p.fields[w[0]] = true
	return field(p.op, w[0], w[1:])
}

func parseTarget(w []string) (Target, error) {
	keys := []string{"target", "account", "region", "boundary", "resource", "direction", "ip-version"}
	if len(w) != 2*len(keys) {
		return Target{}, fmt.Errorf("invalid target header")
	}
	for i, key := range keys {
		if w[2*i] != key {
			return Target{}, fmt.Errorf("expected %q", key)
		}
	}
	t := Target{ID: w[1], AccountID: w[3], Region: w[5], Boundary: w[7], ResourceID: w[9], Direction: w[11], IPVersion: w[13]}
	return t, t.Validate()
}

func parseReference(k, v string) (string, error) {
	switch {
	case k == "ref" && validRef(v):
		return "$" + v, nil
	case k == "uuid" && v != "" && !strings.HasPrefix(v, "$"):
		return v, nil
	default:
		return "", fmt.Errorf("invalid %s reference %q", k, v)
	}
}

func parseOperation(w []string) (*Operation, error) {
	if (len(w) != 4 && len(w) != 7) || (len(w) == 7 && w[4] != "before") {
		return nil, fmt.Errorf("invalid operation header")
	}
	op := Operation{Verb: w[0], Kind: w[1]}
	var err error
	if op.Verb == "create" {
		if w[2] != "as" {
			return nil, fmt.Errorf("expected creation alias")
		}
		op.Ref = w[3]
	} else {
		op.UUID, err = parseReference(w[2], w[3])
		if err != nil {
			return nil, err
		}
	}
	if len(w) == 7 {
		op.Before, err = parseReference(w[5], w[6])
		if err != nil {
			return nil, err
		}
	}
	if op.Verb == "create" || op.Verb == "update" {
		switch op.Kind {
		case "policy":
			op.Rule = &Rule{}
		case "book":
			op.Book = &Book{}
		}
	}
	return &op, op.validate()
}

func (p *scriptParser) end() error {
	var required []string
	if p.op.Rule != nil {
		required = []string{"source", "destination", "service", "action", "enabled"}
	}
	if p.op.Book != nil {
		required = []string{"name", "type"}
	}
	for _, k := range required {
		if !p.fields[k] {
			return fmt.Errorf("missing %s", k)
		}
	}
	if err := p.op.validateBody(); err != nil {
		return err
	}
	if len(p.script.Operations) >= 256 {
		return fmt.Errorf("too many operations")
	}
	p.script.Operations = append(p.script.Operations, *p.op)
	p.op = nil
	return nil
}
