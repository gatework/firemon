package migrate_test

import (
	"errors"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/migrate"
)

func TestMappingMustNameSourceAndTarget(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		mapping migrate.Mapping
	}{
		{"empty interface", migrate.Mapping{Interfaces: map[string]string{"ethernet1": ""}}},
		{"empty router", migrate.Mapping{VirtualRouters: map[string]string{"vr": " "}}},
		{"empty zone key", migrate.Mapping{Zones: map[string]string{"": "outside"}}},
		{"empty service", migrate.Mapping{Services: map[string]string{"svc": "\t"}}},
		{"empty application", migrate.Mapping{Applications: map[string]string{"ssh": " "}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := tc.mapping.Validate(); !errors.Is(err, migrate.ErrInvalidMapping) {
				t.Fatalf("Validate returned %v", err)
			}
			_, err := migrate.Translate(&firemon.Config{Vendor: firemon.VendorHillstone}, tc.mapping, migrate.Target{Vendor: firemon.VendorPaloAlto})
			if !errors.Is(err, migrate.ErrInvalidMapping) {
				t.Fatalf("Translate returned %v", err)
			}
		})
	}
	if err := (migrate.Mapping{}).Validate(); err != nil {
		t.Fatal(err)
	}
}
