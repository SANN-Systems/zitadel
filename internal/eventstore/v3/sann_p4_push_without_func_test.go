package eventstore

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/zitadel/zitadel/internal/database"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/repository/user"
)

// S5: the push path used before setup step 39 has the same guard as the function-based path.
// A protected contact write for a person in the P4 org is denied there too; outside the org it passes.
func TestSannP4PushWithoutFuncGuardsContactPostgres(t *testing.T) {
	db := sannP4MalingDB(t)
	ctx := context.Background()
	seed(t, db, "uten-funksjon-", 1, 10)
	seed(t, db, "utenfor-", 1, 10)
	if _, err := db.ExecContext(ctx, `UPDATE eventstore.events2 SET owner='annen' WHERE aggregate_id='utenfor-0'`); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(`{"org":"sann","journal":"journal","finalizer":"finalizer","kart":"kart","live":"live","deletion":"deletion"}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SANN_P4_POLICY", path)
	es := NewEventstore(&database.DB{DB: db})
	push := func(id, owner string) error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		a := &eventstore.Aggregate{ID: id, Type: "user", InstanceID: "instance", ResourceOwner: owner, Version: "v2"}
		_, err = es.pushWithoutFunc(ctx, tx, user.NewHumanEmailChangedEvent(ctx, a, "ny@example.invalid"))
		return err
	}
	if err := push("uten-funksjon-0", "sann"); err == nil {
		t.Fatal("a protected contact write in the P4 org must be denied without the push function")
	}
	if err := push("utenfor-0", "annen"); err != nil {
		t.Fatalf("a contact write outside the P4 org must pass: %v", err)
	}
}
