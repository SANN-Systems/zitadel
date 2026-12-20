package start

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The policy check must be the first thing startZitadel does. With an empty config any later step
// dereferences nil, so a missing check shows up as a recovered panic and fails as an assertion.
func TestSannP4StartChecksPolicyFirst(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(`{"org":"sann"}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SANN_P4_POLICY", path)
	err := func() (err error) {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("start continued past an invalid SANN_P4_POLICY: %v", r)
			}
		}()
		return startZitadel(context.Background(), &Config{}, "", nil)
	}()
	if err == nil || !strings.Contains(err.Error(), "SANN_P4_POLICY") {
		t.Errorf("start must stop with a SANN_P4_POLICY error, got %v", err)
	}
}
