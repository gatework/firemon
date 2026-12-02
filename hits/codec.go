package hits

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// ErrFormat reports counters that cannot be read.
var ErrFormat = errors.New("hits: invalid counters")

// MarshalJSON writes an explicit array for an empty collection.
func (s Snapshot) MarshalJSON() ([]byte, error) {
	type wire Snapshot
	if s.Counters == nil {
		s.Counters = []Counter{}
	}
	return json.Marshal(wire(s))
}

// UnmarshalJSON requires an explicit count, including for an unused rule.
func (c *Counter) UnmarshalJSON(data []byte) error {
	type fields Counter
	var row struct {
		fields
		Hits *uint64 `json:"hits"`
	}
	if err := decodeObject(data, &row); err != nil {
		return err
	}
	if strings.TrimSpace(row.Rule) == "" || row.Hits == nil {
		return fmt.Errorf("%w: a counter requires a rule and a hit count", ErrFormat)
	}
	*c = Counter(row.fields)
	c.Hits = *row.Hits
	return nil
}

// Decode reads counters exported by another tool: the JSON form of a
// Snapshot, or CSV with a header naming the columns rule, hits and
// optionally last_hit, first_hit, reset and taken (RFC 3339). When the CSV
// omits its collection time, taken and since supply known observation
// bounds. Pass zero for an unknown bound.
func Decode(r io.Reader, taken, since time.Time) (Snapshot, error) {
	const limit = 64 << 20
	body, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return Snapshot{}, err
	}
	if len(body) > limit {
		return Snapshot{}, fmt.Errorf("%w: counters exceed %d bytes", ErrFormat, limit)
	}
	text := strings.TrimSpace(string(body))
	if strings.HasPrefix(text, "{") {
		var doc struct {
			Schema    string          `json:"schema"`
			Result    json.RawMessage `json:"result"`
			Freshness struct {
				Failure string
				Receipt struct{ Failure string }
			}
		}
		if err := decodeObject(body, &doc); err != nil {
			return Snapshot{}, fmt.Errorf("%w: %w", ErrFormat, err)
		}
		wrapped := doc.Schema != "" || doc.Result != nil
		if wrapped {
			if doc.Schema != "firemon.hits.v1" || len(doc.Result) == 0 {
				return Snapshot{}, fmt.Errorf("%w: expected firemon.hits.v1 result", ErrFormat)
			}
			if doc.Freshness.Failure != "" || doc.Freshness.Receipt.Failure != "" {
				return Snapshot{}, fmt.Errorf("%w: counter receipt reports a failure", ErrFormat)
			}
			body = doc.Result
		}
		type snapshotFields Snapshot
		var observation struct {
			snapshotFields
			Unconfirmed bool `json:"unconfirmed"`
		}
		if err := decodeObject(body, &observation); err != nil {
			return Snapshot{}, fmt.Errorf("%w: %w", ErrFormat, err)
		}
		if observation.Unconfirmed {
			return Snapshot{}, fmt.Errorf("%w: unconfirmed counter observation", ErrFormat)
		}
		s := Snapshot(observation.snapshotFields)
		if s.Counters == nil {
			return Snapshot{}, fmt.Errorf("%w: counters must be an array", ErrFormat)
		}
		if wrapped && s.Taken.IsZero() && s.ImportedAt.IsZero() {
			return Snapshot{}, fmt.Errorf("%w: missing observation or import time", ErrFormat)
		}
		return s, nil
	}
	return decodeCSV(text, taken, since)
}

// decodeObject rejects duplicate fields before the standard decoder can
// replace an explicit count or collection with a later value of the same
// name. Match its case-insensitive field lookup.
func decodeObject(data []byte, dst any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	open, err := d.Token()
	if err != nil {
		return err
	}
	if open != json.Delim('{') {
		return fmt.Errorf("%w: expected a JSON object", ErrFormat)
	}
	names := map[string]bool{}
	var value json.RawMessage
	for d.More() {
		token, err := d.Token()
		if err != nil {
			return err
		}
		field, ok := token.(string)
		if !ok {
			return fmt.Errorf("%w: expected a field name", ErrFormat)
		}
		name := strings.Map(foldFieldRune, field)
		if names[name] {
			return fmt.Errorf("%w: duplicate field %q", ErrFormat, name)
		}
		names[name] = true
		if err := d.Decode(&value); err != nil {
			return err
		}
	}
	return json.Unmarshal(data, dst)
}

// The JSON decoder treats Unicode simple-fold equivalents as the same
// field. SimpleFold cycles through those runes in ascending order.
func foldFieldRune(r rune) rune {
	for {
		next := unicode.SimpleFold(r)
		if next <= r {
			return next
		}
		r = next
	}
}

func decodeCSV(text string, taken, since time.Time) (Snapshot, error) {
	rows, err := csv.NewReader(strings.NewReader(text)).ReadAll()
	if err != nil || len(rows) < 2 {
		return Snapshot{}, fmt.Errorf("%w: CSV needs a header and rows", ErrFormat)
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		h = strings.ToLower(strings.TrimSpace(h))
		if _, exists := col[h]; exists {
			return Snapshot{}, fmt.Errorf("%w: duplicate CSV column %q", ErrFormat, h)
		}
		col[h] = i
	}
	_, okR := col["rule"]
	_, okH := col["hits"]
	if !okR || !okH {
		return Snapshot{}, fmt.Errorf("%w: CSV needs rule and hits columns", ErrFormat)
	}
	s := Snapshot{Taken: taken, Since: since}
	var observed time.Time
	var missingEnd bool
	for n, row := range rows[1:] {
		c, end, err := csvCounter(row, col)
		if err != nil {
			return Snapshot{}, fmt.Errorf("%w: row %d: %w", ErrFormat, n+2, err)
		}
		if !end.IsZero() {
			if !observed.IsZero() && !end.Equal(observed) {
				return Snapshot{}, fmt.Errorf("%w: row %d belongs to another collection time", ErrFormat, n+2)
			}
			observed = end
			s.Taken = end
		} else {
			missingEnd = true
		}
		s.Counters = append(s.Counters, c)
	}
	if missingEnd && !observed.IsZero() && !taken.Equal(observed) {
		return Snapshot{}, fmt.Errorf("%w: rows without a collection time need the same explicit cutoff", ErrFormat)
	}
	return s, nil
}

// csv.Reader has already checked that every row matches the header width.
func csvCounter(row []string, col map[string]int) (Counter, time.Time, error) {
	var end time.Time
	hits, err := strconv.ParseUint(strings.TrimSpace(row[col["hits"]]), 10, 64)
	if err != nil {
		return Counter{}, end, err
	}
	c := Counter{Rule: strings.TrimSpace(row[col["rule"]]), Hits: hits}
	if c.Rule == "" {
		return Counter{}, end, errors.New("missing rule")
	}
	for _, field := range [...]struct {
		name string
		dst  *time.Time
	}{
		{"last_hit", &c.LastHit}, {"first_hit", &c.FirstHit}, {"reset", &c.Reset}, {"taken", &end},
	} {
		i, ok := col[field.name]
		if !ok || strings.TrimSpace(row[i]) == "" {
			continue
		}
		*field.dst, err = time.Parse(time.RFC3339, strings.TrimSpace(row[i]))
		if err != nil {
			return Counter{}, time.Time{}, fmt.Errorf("%s: %w", field.name, err)
		}
	}
	return c, end, nil
}
