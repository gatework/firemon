package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/planfile"
)

// StoredPlan retains the approved envelope and the baseline needed to reproduce
// its proof even after a successful write changed the running configuration.
type StoredPlan struct {
	planfile.Binding
	Document    *planfile.Document
	baseline    *firemon.Firewall
	unversioned bool
}

type approval struct {
	ModelStored bool             `json:"model_stored,omitempty"`
	Binding     planfile.Binding `json:"binding"`
	Envelope    json.RawMessage  `json:"envelope"`
}

// StorePlan publishes an authenticated envelope and, when available, its source model.
func StorePlan(ctx context.Context, root string, doc *planfile.Document, b planfile.Binding, cfg *firemon.Config) error {
	if err := doc.CheckModel(); err != nil {
		return err
	}
	if err := doc.CheckBinding(b); err != nil {
		return err
	}
	if cfg != nil {
		fw, err := firemon.Compile(cfg)
		if err != nil {
			return err
		}
		if evidence.Digest(fw.Fingerprint()) != doc.Baseline() {
			return planfile.ErrReview
		}
	}
	st, err := store.Open(root)
	if err != nil {
		return err
	}
	key := "plans/" + string(doc.Digest())
	lock, err := st.Lock(ctx, key, 30*time.Second)
	if err != nil {
		return err
	}
	defer lock.Close()
	var old approval
	switch err := st.ReadJSON(ctx, key+"/approval.json", 64<<20, &old); {
	case err == nil:
		original, err := planfile.Decode(old.Envelope)
		if err != nil || original.Digest() != doc.Digest() {
			return planfile.ErrReview
		}
		if !old.Binding.Equal(b) {
			// A previously portable approval can receive its original model
			// from a matching backup. The first bound connection stays fixed.
			source := b
			source.Target, source.Environment, source.Snapshot = old.Binding.Target, old.Binding.Environment, old.Binding.Snapshot
			if cfg == nil || old.ModelStored || !old.Binding.Equal(source) {
				return planfile.ErrReview
			}
			b = old.Binding
		}
		if cfg == nil {
			return nil
		}
	case !errors.Is(err, store.ErrNotFound):
		return err
	}
	if cfg != nil {
		if _, err := st.WriteJSON(ctx, key+"/baseline.json", cfg); err != nil {
			return err
		}
	}
	_, err = st.WriteJSON(ctx, key+"/approval.json", approval{Binding: b, Envelope: doc.Bytes(), ModelStored: cfg != nil})
	return err
}

// LoadPlan verifies the approved identity and the stored baseline before use.
func LoadPlan(ctx context.Context, root, digest string) (*StoredPlan, error) {
	return loadPlan(ctx, root, digest, false)
}

// InspectPlan opens an approved envelope and its binding for historical readback.
func InspectPlan(ctx context.Context, root, digest string) (*StoredPlan, error) {
	return loadPlan(ctx, root, digest, true)
}

func loadPlan(ctx context.Context, root, digest string, inspect bool) (*StoredPlan, error) {
	if !evidence.Digest(digest).Valid() {
		return nil, planfile.ErrReview
	}
	st, err := store.OpenExisting(root)
	if err != nil {
		return nil, err
	}
	key := "plans/" + digest
	var a approval
	if err := st.ReadJSON(ctx, key+"/approval.json", 64<<20, &a); err != nil {
		return nil, err
	}
	doc, err := planfile.Inspect(a.Envelope)
	if err != nil {
		return nil, err
	}
	if string(doc.Digest()) != digest {
		return nil, planfile.ErrReview
	}
	if err := doc.CheckBinding(a.Binding); err != nil {
		return nil, err
	}
	if err := doc.CheckModel(); err != nil {
		if inspect {
			return &StoredPlan{Binding: a.Binding, Document: doc}, nil
		}
		return nil, err
	}
	return loadPlanBaseline(ctx, st, key, a, doc)
}

func loadPlanBaseline(ctx context.Context, st *store.Store, key string, a approval, doc *planfile.Document) (*StoredPlan, error) {
	var cfg firemon.Config
	if err := st.ReadJSON(ctx, key+"/baseline.json", 256<<20, &cfg); errors.Is(err, store.ErrNotFound) && !a.ModelStored {
		return &StoredPlan{Binding: a.Binding, Document: doc}, nil
	} else if err != nil {
		return nil, err
	}
	if cfg.TimeZone != "" {
		loc, err := time.LoadLocation(cfg.TimeZone)
		if err != nil {
			return nil, err
		}
		cfg.Location = loc
	}
	fw, err := firemon.Compile(&cfg)
	if err != nil {
		return nil, err
	}
	if evidence.Digest(fw.Fingerprint()) != doc.Baseline() {
		return nil, planfile.ErrReview
	}
	return &StoredPlan{Binding: a.Binding, Document: doc, baseline: fw, unversioned: cfg.Vendor == firemon.VendorPaloAlto && cfg.Version == ""}, nil
}

func (p *StoredPlan) platform() (bootstrap.Platform, error) {
	loc, err := time.LoadLocation(p.TimeZone)
	if err != nil {
		return bootstrap.Platform{}, err
	}
	return bootstrap.Lookup(p.Document.Vendor(), loc, p.ServiceOverrides)
}

func (p *StoredPlan) request(ctx context.Context, root string, open deploy.Opener, guard deploy.Guard, platform bootstrap.Platform, at time.Time) (deploy.Request, error) {
	var version string
	if p.baseline == nil {
		cfg, liveVersion, err := deploy.ReadBaseline(ctx, open, guard, p.Target, p.Document)
		if err != nil {
			return deploy.Request{}, fmt.Errorf("the portable approval needs its original baseline: %w", err)
		}
		version = liveVersion
		if err := StorePlan(ctx, root, p.Document, p.Binding, cfg); err != nil {
			return deploy.Request{}, err
		}
		p, err = LoadPlan(ctx, root, string(p.Document.Digest()))
		if err != nil {
			return deploy.Request{}, err
		}
	}
	plan, _, err := p.Document.ReplayContext(ctx, p.baseline, platform, at)
	return deploy.Request{Plan: plan, Review: p.Document, Device: p.Target, UnversionedPAN: p.unversioned, LiveVersion: version}, err
}
