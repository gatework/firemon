package filestore

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gatework/firemon"
)

// Errors.
var (
	ErrInvalidName = errors.New("filestore: invalid device name")
	ErrNotFound    = errors.New("filestore: snapshot not found")
	ErrCorrupt     = errors.New("filestore: snapshot does not match its fingerprint")
	// ErrMissingRaw prevents a stale model being used without its original configuration.
	ErrMissingRaw = fmt.Errorf("%w: missing archived configuration", ErrCorrupt)
	// ErrChanged reports a different physical device or a superseded generation.
	ErrChanged = errors.New("filestore: snapshot changed")
	// ErrStale reports a snapshot stored by another model version: parse
	// its raw text again and save it.
	ErrStale = errors.New("filestore: snapshot stored by another version")
)

// maxFile bounds every file read from the store.
const maxFile = 256 << 20

const (
	rawFile    = "raw.txt"
	configFile = "config.json"
	metaFile   = "meta.json"

	// ruleSourceVersion tracks capture of native rule statements independently
	// of the policy model used to verify deployment baselines.
	ruleSourceVersion = 1
)

// Snapshot is one device's collected configuration.
type Snapshot struct {
	Device string `json:"device"`
	// Environment, Member and View bind journal readbacks to their acquisition scope.
	Environment string `json:"environment,omitempty"`
	WriteReview string `json:"write_review,omitempty"`
	Member      string `json:"member,omitempty"`
	View        string `json:"view,omitempty"`
	// PendingSince identifies a possible physical write after the last confirmed observation.
	PendingSince time.Time `json:"pending_since,omitzero"`
	// Persistence records the device's save/commit outcome for a verified running configuration.
	Persistence string         `json:"persistence,omitempty"`
	Vendor      firemon.Vendor `json:"vendor"`
	Host        string         `json:"host,omitempty"`
	CollectedAt time.Time      `json:"collected_at,omitzero"`
	SavedAt     time.Time      `json:"saved_at,omitzero"`
	Fingerprint string         `json:"fingerprint"`
	// Model is the firemon.ModelVersion the configuration was stored with.
	Model int `json:"model,omitempty"`
	// File identifies an imported backup. CollectedAt is the time of a
	// device observation; ImportedAt is when the backup entered the store.
	File       string    `json:"file,omitempty"`
	ImportedAt time.Time `json:"imported_at,omitzero"`
	// TimeZone is the parser's schedule time zone, retained for model upgrades.
	TimeZone string `json:"time_zone,omitempty"`
	// Config and Raw are stored in their own files.
	Config *firemon.Config `json:"-"`
	// Firewall is the verified index built when loading Config.
	Firewall *firemon.Firewall `json:"-"`
	Raw      string            `json:"-"`
	// ServiceBook is the effective predefined service book used by the
	// parser. It belongs to the same generation as Config and Raw.
	ServiceBook firemon.ServiceBook `json:"-"`
	// revision identifies the published manifest for conditional refreshes.
	revision    string
	upgrade     bool
	recoveryKey string
}

// manifest atomically selects immutable bytes for both parts of a collection.
// Empty hashes identify the original three-file layout.
type manifest struct {
	Snapshot
	RawHash    string `json:"raw_sha256,omitempty"`
	ConfigHash string `json:"config_sha256,omitempty"`
}

// storedConfig keeps parser inputs with the content-hashed configuration.
// Older generations kept only the predefined objects in the parsed model.
type storedConfig struct {
	firemon.Config
	ServiceBook       firemon.ServiceBook `json:"predefined_services,omitempty"`
	RuleSourceVersion int                 `json:"rule_source_version,omitempty"`
}

func collectedServices(book firemon.ServiceBook, services []firemon.Service) firemon.ServiceBook {
	if book != nil {
		return book
	}
	book = make(firemon.ServiceBook)
	for _, s := range services {
		if s.Predefined {
			book[s.Name] = slices.Clone(s.Entries)
		}
	}
	return book
}

// Files supplies private directories, bounded reads and durable atomic writes.
type Files interface {
	PrepareDirectory(path string) error
	Read(ctx context.Context, path string, limit int64) ([]byte, error)
	Write(ctx context.Context, path string, body []byte) error
	Lock(ctx context.Context, path string) (io.Closer, error)
}

// Store is a snapshot directory. Readers see one published collection;
// writers serialize publication per device across processes.
type Store struct {
	root  string
	files Files
}

// New opens root, creating it with private permissions when missing.
func New(root string, files Files) (*Store, error) {
	if files == nil {
		return nil, errors.New("filestore: file operations required")
	}
	if err := files.PrepareDirectory(root); err != nil {
		return nil, fmt.Errorf("filestore: %w", err)
	}
	return &Store{root: root, files: files}, nil
}

// Save stores snap as the device's latest snapshot. After a name is bound to
// a management address, each new collection must identify the same address.
func (s *Store) Save(ctx context.Context, snap Snapshot) (Snapshot, error) {
	return s.save(ctx, snap, nil)
}

// Head reads the physical identity, evidence times and publication revision
// without opening or compiling the archived configuration.
func (s *Store) Head(ctx context.Context, device string) (Snapshot, error) {
	m, err := s.meta(ctx, device)
	return m.Snapshot, err
}

// Refresh replaces the collection selected by expected, obtained from
// List, Load or Save. A nil expected creates a previously unrecorded name.
// A concurrent publication or different physical target returns ErrChanged.
func (s *Store) Refresh(ctx context.Context, snap Snapshot, expected *Snapshot) (Snapshot, error) {
	revision := ""
	if expected != nil {
		if expected.Device != snap.Device || expected.revision == "" {
			return Snapshot{}, ErrChanged
		}
		revision = expected.revision
	}
	return s.save(ctx, snap, &revision)
}

// BindHost reconciles a recorded management address with one supplied by
// the caller. Equivalent IP spellings and DNS host-name case are immaterial.
func BindHost(recorded, requested string) (string, error) {
	normalize := func(name string) string {
		if a, err := netip.ParseAddr(name); err == nil {
			return a.Unmap().String()
		}
		return strings.ToLower(strings.TrimSuffix(name, "."))
	}
	if recorded != "" && requested != "" && normalize(recorded) != normalize(requested) {
		return "", ErrChanged
	}
	return normalize(cmp.Or(recorded, requested)), nil
}

// Load returns the device's latest configuration. Raw is populated from the
// selected generation when the rule source needs recapturing or the model
// needs reparsing. A stale model is returned with ErrStale.
func (s *Store) Load(ctx context.Context, device string) (Snapshot, error) {
	m, err := s.meta(ctx, device)
	if err != nil {
		return Snapshot{}, err
	}
	if m.Model != firemon.ModelVersion {
		return s.loadStale(ctx, m)
	}
	body, err := s.readPart(ctx, m, configFile, m.ConfigHash)
	if err != nil {
		return Snapshot{}, fmt.Errorf("filestore: read configuration: %w", err)
	}
	var stored storedConfig
	if err := json.Unmarshal(body, &stored); err != nil {
		return Snapshot{}, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	cfg := &stored.Config
	if err := restoreZone(cfg); err != nil {
		return Snapshot{}, err
	}
	m.Config = cfg
	m.ServiceBook = collectedServices(stored.ServiceBook, cfg.Services)
	if stored.RuleSourceVersion < ruleSourceVersion && len(cfg.Rules) > 0 {
		// Earlier recorders could truncate a rule or synthesize a closing line.
		for _, rule := range cfg.Rules {
			delete(cfg.Source, firemon.SourceKey(firemon.SourceRule, rule.ID))
		}
		if m.RawHash != digest(nil) {
			raw, err := s.readPart(ctx, m, rawFile, m.RawHash)
			if err != nil && !(m.RawHash == "" && errors.Is(err, os.ErrNotExist)) {
				return Snapshot{}, fmt.Errorf("filestore: read raw configuration: %w", err)
			}
			m.Raw = string(raw)
			if recovered, ok := s.recovered(ctx, &m, body); ok {
				return recovered, nil
			}
		}
	}
	m.Firewall, err = firemon.Compile(cfg)
	if err != nil {
		return Snapshot{}, err
	}
	if m.Firewall.Fingerprint() != m.Fingerprint || cfg.Vendor != m.Vendor {
		return Snapshot{}, ErrCorrupt
	}
	return m.Snapshot, nil
}

func restoreZone(cfg *firemon.Config) error {
	if cfg.TimeZone == "" {
		return nil
	}
	loc, err := time.LoadLocation(cfg.TimeZone)
	if err != nil {
		return fmt.Errorf("filestore: time zone %q: %w", cfg.TimeZone, err)
	}
	cfg.Location = loc
	return nil
}

// Raw returns the collected configuration text of a device.
func (s *Store) Raw(ctx context.Context, device string) (string, error) {
	m, err := s.meta(ctx, device)
	if err != nil {
		return "", err
	}
	body, err := s.readPart(ctx, m, rawFile, m.RawHash)
	if err != nil {
		return "", fmt.Errorf("filestore: read raw configuration: %w", err)
	}
	return string(body), nil
}

// List returns the metadata of every complete snapshot, ordered by device.
func (s *Store) List(ctx context.Context) ([]Snapshot, error) {
	entries, err := os.ReadDir(s.root)
	if err != nil {
		return nil, fmt.Errorf("filestore: %w", err)
	}
	out := make([]Snapshot, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() || e.Name() == parsedDir || ValidateName(e.Name()) != nil {
			continue
		}
		snap, err := s.meta(ctx, e.Name())
		if errors.Is(err, ErrNotFound) {
			continue // incomplete: metadata is written last
		}
		if err != nil {
			return nil, err
		}
		out = append(out, snap.Snapshot)
	}
	slices.SortFunc(out, func(a, b Snapshot) int { return strings.Compare(a.Device, b.Device) })
	return out, nil
}

func (s *Store) save(ctx context.Context, snap Snapshot, expected *string) (_ Snapshot, err error) {
	if err := ValidateName(snap.Device); err != nil {
		return Snapshot{}, err
	}
	fw := snap.Firewall
	if snap.Config != nil {
		fw, err = firemon.Compile(snap.Config)
		if err != nil {
			return Snapshot{}, err
		}
	} else if fw != nil {
		snap.Config = fw.Config()
	} else {
		return Snapshot{}, errors.New("filestore: snapshot without configuration")
	}
	snap.Firewall = fw
	snap.Fingerprint, snap.Vendor, snap.Model = fw.Fingerprint(), snap.Config.Vendor, firemon.ModelVersion
	snap.TimeZone = snap.Config.TimeZone
	if snap.TimeZone == "" && snap.Config.Location != nil {
		snap.TimeZone = snap.Config.Location.String()
	}
	dir := filepath.Join(s.root, snap.Device)
	if err := s.files.PrepareDirectory(dir); err != nil {
		return Snapshot{}, fmt.Errorf("filestore: %w", err)
	}
	lock, err := s.files.Lock(ctx, filepath.Join(dir, ".write.lock"))
	if err != nil {
		return Snapshot{}, fmt.Errorf("filestore: lock snapshot: %w", err)
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	current, newer, err := s.checkRevision(ctx, &snap, expected)
	if err != nil {
		return Snapshot{}, err
	}
	if newer {
		return s.Load(ctx, snap.Device)
	}
	config, err := json.Marshal(storedConfig{Config: *snap.Config, ServiceBook: snap.ServiceBook, RuleSourceVersion: ruleSourceVersion})
	if err != nil {
		return Snapshot{}, fmt.Errorf("filestore: encode configuration: %w", err)
	}
	if len(snap.Raw) > maxFile || len(config) > maxFile {
		return Snapshot{}, errors.New("filestore: snapshot exceeds file size limit")
	}
	raw := []byte(snap.Raw)
	m := manifest{Snapshot: snap, RawHash: digest(raw), ConfigHash: digest(config)}
	snap.Persistence = current.persistenceAfter(snap.Persistence, m.RawHash)
	m.Persistence = snap.Persistence
	meta, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return Snapshot{}, fmt.Errorf("filestore: encode metadata: %w", err)
	}
	for _, part := range []struct {
		name, sum, previous string
		body                []byte
	}{{rawFile, m.RawHash, current.RawHash, raw}, {configFile, m.ConfigHash, current.ConfigHash, config}} {
		if part.sum == part.previous {
			if _, err := s.readPart(ctx, current, part.name, part.sum); err == nil {
				continue
			}
		}
		if err := s.files.Write(ctx, filepath.Join(dir, partName(part.name, part.sum)), part.body); err != nil {
			return Snapshot{}, fmt.Errorf("filestore: write %s: %w", part.name, err)
		}
	}
	if err := s.files.Write(ctx, filepath.Join(dir, metaFile), meta); err != nil {
		return Snapshot{}, fmt.Errorf("filestore: write metadata: %w", err)
	}
	snap.revision, snap.upgrade = digest(meta), false
	snap.ServiceBook = collectedServices(snap.ServiceBook, snap.Config.Services)
	return snap, nil
}

// An ordinary read proves the observed running configuration. It carries a
// prior save warning forward and cannot establish persistence after a write.
func (m manifest) persistenceAfter(observed, rawHash string) string {
	if observed != "" {
		return observed
	}
	if m.RawHash == rawHash && m.Persistence != "" && m.Persistence != "confirmed" {
		return m.Persistence
	}
	if !m.PendingSince.IsZero() {
		return "unconfirmed"
	}
	return ""
}

// checkRevision checks the physical binding under the publication lock.
// A superseded model upgrade may read the newer collection as it stands.
func (s *Store) checkRevision(ctx context.Context, snap *Snapshot, expected *string) (manifest, bool, error) {
	revision := snap.revision
	if expected != nil {
		revision = *expected
	}
	current, err := s.meta(ctx, snap.Device)
	if errors.Is(err, ErrNotFound) {
		if revision != "" && (expected != nil || snap.upgrade) {
			return manifest{}, false, ErrChanged
		}
		snap.Host, err = BindHost("", snap.Host)
		return manifest{}, false, err
	}
	if err != nil {
		return manifest{}, false, err
	}
	if current.Vendor != snap.Vendor || (current.Host != "" && snap.Host == "") {
		return current, false, ErrChanged
	}
	snap.Host, err = BindHost(current.Host, snap.Host)
	if err != nil {
		return current, false, err
	}
	if expected != nil && current.revision != revision {
		return current, false, ErrChanged
	}
	if !current.PendingSince.IsZero() && (snap.File != "" || snap.CollectedAt.Before(current.PendingSince) ||
		snap.CollectedAt.Equal(current.PendingSince) && snap.Persistence == "") {
		return current, false, ErrPending
	}
	if !snap.CollectedAt.IsZero() && snap.CollectedAt.Before(current.CollectedAt) {
		return current, false, ErrChanged
	}
	return current, snap.upgrade && current.revision != revision, nil
}

func (s *Store) meta(ctx context.Context, device string) (manifest, error) {
	if err := ValidateName(device); err != nil {
		return manifest{}, err
	}
	body, err := s.files.Read(ctx, filepath.Join(s.root, device, metaFile), maxFile)
	if errors.Is(err, os.ErrNotExist) {
		return manifest{}, fmt.Errorf("%w: %s", ErrNotFound, device)
	}
	if err != nil {
		return manifest{}, fmt.Errorf("filestore: read metadata: %w", err)
	}
	var snap manifest
	if err := json.Unmarshal(body, &snap); err != nil {
		return manifest{}, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	if snap.Device != device || !validDigest(snap.Fingerprint) || (snap.RawHash == "") != (snap.ConfigHash == "") ||
		(snap.RawHash != "" && (!validDigest(snap.RawHash) || !validDigest(snap.ConfigHash))) {
		return manifest{}, ErrCorrupt
	}
	snap.revision = digest(body)
	return snap, nil
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func validDigest(s string) bool {
	_, err := hex.DecodeString(s)
	return len(s) == sha256.Size*2 && err == nil
}

func partName(name, hash string) string {
	if hash == "" {
		return name
	}
	return hash + "." + name
}

func (s *Store) loadStale(ctx context.Context, m manifest) (Snapshot, error) {
	raw, err := s.readPart(ctx, m, rawFile, m.RawHash)
	if errors.Is(err, os.ErrNotExist) || err == nil && len(bytes.TrimSpace(raw)) == 0 {
		return Snapshot{}, ErrMissingRaw
	}
	if err != nil {
		return Snapshot{}, err
	}
	m.Raw, m.upgrade = string(raw), true
	// Decode only parser inputs and the predefined objects that older
	// writers retained. The old policy model itself can have changed.
	body, err := s.readPart(ctx, m, configFile, m.ConfigHash)
	if err != nil {
		return Snapshot{}, err
	}
	var old struct {
		TimeZone    string              `json:"time_zone"`
		Services    []firemon.Service   `json:"services"`
		ServiceBook firemon.ServiceBook `json:"predefined_services"`
	}
	if err := json.Unmarshal(body, &old); err != nil {
		return Snapshot{}, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	m.TimeZone = cmp.Or(m.TimeZone, old.TimeZone)
	m.ServiceBook = collectedServices(old.ServiceBook, old.Services)
	if recovered, ok := s.recovered(ctx, &m, body); ok {
		return recovered, nil
	}
	return m.Snapshot, ErrStale
}

func (s *Store) readPart(ctx context.Context, m manifest, name, hash string) ([]byte, error) {
	body, err := s.files.Read(ctx, filepath.Join(s.root, m.Device, partName(name, hash)), maxFile)
	if err != nil {
		return nil, err
	}
	if hash != "" && digest(body) != hash {
		return nil, ErrCorrupt
	}
	return body, nil
}

// ValidateName checks that a device snapshot name is a single supported path element.
func ValidateName(name string) error {
	if name == "" || name == "." || name == ".." || name == parsedDir || strings.ContainsAny(name, `/\`+"\x00") || len(name) > 128 {
		return fmt.Errorf("%w: %q", ErrInvalidName, name)
	}
	return nil
}
