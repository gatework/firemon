package filestore

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"time"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/environment"
)

// Journals identifies one environment's write root and all known evidence
// roots. Paths are absolute and already include the NetOps version directory.
type Journals struct {
	root, active string
	history      []string
	environment  JournalEnvironment
	bound        bool
}

// Root returns the selected evidence directory, including its version.
func (s Journals) Root() string { return s.root }

// Active returns the environment's only write directory.
func (s Journals) Active() string { return s.active }

// History lists known historical evidence directories.
func (s Journals) History() []string { return slices.Clone(s.history) }

// Writable reports whether Bind authorized this handle for new executions.
func (s Journals) Writable() bool { return s.bound && s.root != "" && s.root == s.active }

// ErrHistoricalJournal prevents a new write to an alternate evidence directory.
var ErrHistoricalJournal = errors.New("filestore: historical journal permits only inspection and verification of the original execution")

const bindingFile = "journal-roots.json"

type journalBinding struct {
	Active  string   `json:"active"`
	History []string `json:"history"`
}

// JournalEnvironment resolves SDK and CLI operations against the same environment.
// Requested roots must be resolved with bootstrap.VersionedDir exactly once.
type JournalEnvironment struct {
	Layout bootstrap.Env
	Name   string
}

// Resolve looks up a historical reference without creating or changing any data.
func (e JournalEnvironment) Resolve(ctx context.Context, requested, ref string) (Journals, error) {
	dir, err := e.directory()
	if err != nil {
		return Journals{}, err
	}
	files, err := store.OpenExisting(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Journals{}, err
	}
	return e.resolve(ctx, dir, files, requested, ref, false)
}

// Bind pins the first writer under an environment-wide lock. An explicit
// directory on a later call can never replace an existing binding.
func (e JournalEnvironment) Bind(ctx context.Context, requested string) (out Journals, err error) {
	dir, err := e.directory()
	if err != nil {
		return out, err
	}
	files, err := store.Open(dir)
	if err != nil {
		return out, err
	}
	lock, err := files.Lock(ctx, bindingFile, 30*time.Second)
	if err != nil {
		return out, err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	return e.resolve(ctx, dir, files, requested, "", true)
}

func (e JournalEnvironment) directory() (string, error) {
	layout := e.Layout
	layout.App = "firemon"
	dir := layout.ToolDir(e.Name)
	if dir == "" {
		return "", errors.New("filestore: environment data directory required")
	}
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("filestore: environment directory: %w", err)
	}
	return absolute, nil
}

func (e JournalEnvironment) resolve(ctx context.Context, dir string, files *store.Store, requested, ref string, bind bool) (Journals, error) {
	var b journalBinding
	if files != nil {
		err := files.ReadJSON(ctx, bindingFile, 1<<20, &b)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return Journals{}, err
		}
		if err == nil && !filepath.IsAbs(b.Active) {
			return Journals{}, errors.New("filestore: invalid journal binding")
		}
	}
	indexed, owner, err := e.index(ctx, ref)
	if err != nil {
		return Journals{}, err
	}
	if requested != "" {
		requested, err = filepath.Abs(requested)
		if err != nil {
			return Journals{}, fmt.Errorf("filestore: journal directory: %w", err)
		}
	}
	def := filepath.Join(dir, "deploy")
	roots, err := journalRoots(def, append(slices.Clone(b.History), indexed...))
	if err != nil {
		return Journals{}, err
	}
	active := b.Active
	if active == "" {
		switch {
		case slices.Contains(roots, def), len(roots) > 1:
			active = def
		case len(roots) == 1:
			active = roots[0]
		default:
			active = cmp.Or(requested, def)
		}
	}
	newRoot := b.Active == "" && !slices.Contains(roots, active)
	history := slices.DeleteFunc(roots, func(root string) bool { return root == active })
	out := Journals{active: active, root: cmp.Or(requested, owner, active), history: history, environment: e}
	if !bind {
		return out, nil
	}
	if out.root != out.active {
		return Journals{}, fmt.Errorf("%w (active %s)", ErrHistoricalJournal, out.active)
	}
	if err := out.saveBinding(ctx, files, b, newRoot); err != nil {
		return Journals{}, err
	}
	out.bound = true
	return out, nil
}

func journalRoots(def string, roots []string) ([]string, error) {
	if prior, err := store.OpenExisting(def); err == nil {
		names, err := prior.List("")
		if err != nil {
			return nil, err
		}
		if len(names) > 0 {
			roots = append(roots, def)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	slices.Sort(roots)
	return slices.Compact(roots), nil
}

// Older versions indexed external roots alone. Include every one, even
// when the current invocation names a new approval or the default root.
func (e JournalEnvironment) index(ctx context.Context, ref string) ([]string, string, error) {
	path, err := environment.Path(e.Layout.DataRoot(), e.Name)
	if err != nil {
		return nil, "", err
	}
	var roots []string
	var owner string
	err = environment.Read(ctx, path, func(db *sql.DB) (err error) {
		var exists bool
		if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='firemon_journals')").Scan(&exists); err != nil {
			return fmt.Errorf("filestore: journal index schema: %w", err)
		}
		if !exists {
			return nil
		}
		rows, err := db.QueryContext(ctx, "SELECT path,MAX(reference=?) FROM firemon_journals GROUP BY path", ref)
		if err != nil {
			return fmt.Errorf("filestore: journal index: %w", err)
		}
		defer func() { err = errors.Join(err, rows.Close()) }()
		for rows.Next() {
			var path string
			var found bool
			if err := rows.Scan(&path, &found); err != nil {
				return fmt.Errorf("filestore: journal reference: %w", err)
			}
			if !filepath.IsAbs(path) {
				return errors.New("filestore: invalid indexed journal path")
			}
			if found {
				owner = path
			}
			roots = append(roots, path)
		}
		return rows.Err()
	})
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "", nil
	}
	return roots, owner, err
}

// OpenExecutions opens the selected evidence store. A noncurrent store
// accepts only verification attempts naming an original write.
func (s Journals) OpenExecutions() (*Executions, error) {
	if s.root == "" || s.active == "" {
		return nil, ErrHistoricalJournal
	}
	j, err := openExecutions(s.root)
	if err != nil {
		return nil, err
	}
	j.selection = s
	if s.root == s.active {
		j.history = slices.Clone(s.history)
	}
	return j, nil
}

// Recheck confirms the selected lock and history before starting a change.
// A newly indexed historical directory requires reopening the handle.
func (s Journals) Recheck(ctx context.Context) error {
	if s.root == "" || s.active == "" {
		return ErrHistoricalJournal
	}
	latest, err := s.environment.Bind(ctx, s.active)
	if err != nil {
		return err
	}
	if !slices.Equal(latest.history, s.history) {
		return errors.New("filestore: journal history changed; reopen the environment")
	}
	return nil
}

func (s Journals) saveBinding(ctx context.Context, files *store.Store, previous journalBinding, newRoot bool) error {
	for _, root := range s.history {
		if !filepath.IsAbs(root) {
			return errors.New("filestore: invalid historical directory")
		}
		if _, err := store.OpenExisting(root); err != nil {
			return fmt.Errorf("filestore: cannot check historical journal %s: %w", root, err)
		}
	}
	// Never recreate lost evidence under a previously pinned or indexed name.
	if newRoot {
		if _, err := store.Open(s.active); err != nil {
			return err
		}
	} else if _, err := store.OpenExisting(s.active); err != nil {
		return fmt.Errorf("filestore: cannot check active journal %s: %w", s.active, err)
	}
	if previous.Active == s.active && slices.Equal(previous.History, s.history) {
		return nil
	}
	_, err := files.WriteJSON(ctx, bindingFile, journalBinding{Active: s.active, History: s.history})
	return err
}
