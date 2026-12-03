package command

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	"github.com/zitadel/zitadel/internal/database"
	"github.com/zitadel/zitadel/internal/eventstore"
	esql "github.com/zitadel/zitadel/internal/eventstore/repository/sql"
	v3 "github.com/zitadel/zitadel/internal/eventstore/v3"
	"github.com/zitadel/zitadel/internal/repository/user"
)

// sannP4SetPolicy writes a complete P4 policy for org and sets SANN_P4_POLICY for this test only.
// The fixture user belongs to "sann-org".
func sannP4SetPolicy(t *testing.T, org string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	policy := `{"org":"` + org + `","journal":"journal","finalizer":"finalizer","kart":"kart","live":"live","deletion":"deletion"}`
	require.NoError(t, os.WriteFile(path, []byte(policy), 0600))
	t.Setenv("SANN_P4_POLICY", path)
}

func (f *sannFixture) verified(t *testing.T) int {
	t.Helper()
	var count int
	err := f.db.DB.QueryRow(`SELECT count(*) FROM eventstore.events2 WHERE instance_id=$1 AND aggregate_id=$2 AND event_type=$3`, f.agg.InstanceID, f.agg.ID, user.HumanEmailVerifiedType).Scan(&count)
	require.NoError(t, err)
	return count
}

// S1: with patch 0001 and P4 together, a correct email code for a person in the P4 org is
// reserved in its own push, and the success push is then denied by P4. The attempt is used.
func TestSannP4EmailVerificationInP4OrgPostgres(t *testing.T) {
	t.Run("person-org", func(t *testing.T) {
		f := newSannFixture(t)
		sannP4SetPolicy(t, f.agg.ResourceOwner)
		g := f.email(t)
		var mu sync.Mutex
		var pushes [][]eventstore.EventType
		f.intercept(func(_ context.Context, _ database.ContextQueryExecuter, cmds []eventstore.Command) {
			types := make([]eventstore.EventType, 0, len(cmds))
			for _, c := range cmds {
				types = append(types, c.Type())
			}
			mu.Lock()
			pushes = append(pushes, types)
			mu.Unlock()
		})
		err := f.verify("email", "a")
		require.ErrorContains(t, err, "SANN-P4")
		require.Equal(t, [][]eventstore.EventType{{user.HumanEmailVerificationFailedType}, {user.HumanEmailVerifiedType}}, pushes,
			"reservation and success must be separate pushes")
		require.Zero(t, f.verified(t), "P4 must deny the email verification")
		require.Equal(t, 1, f.count(t, user.HumanEmailVerificationFailedType, g), "the attempt is used")
		var reservations int
		err = f.db.DB.QueryRow(`SELECT count(*) FROM eventstore.unique_constraints WHERE instance_id=$1 AND unique_type='sann_code_attempt'`, f.agg.InstanceID).Scan(&reservations)
		require.NoError(t, err)
		require.Equal(t, 1, reservations, "the reservation is committed before P4 denies the success")
	})
	t.Run("other-org", func(t *testing.T) {
		f := newSannFixture(t)
		sannP4SetPolicy(t, "sann-p4-annen-org")
		f.email(t)
		require.NoError(t, f.verify("email", "a"), "users outside the P4 org verify as before")
		require.Equal(t, 1, f.verified(t))
	})
}

// S4: replaces T10 variant 8 when a policy is set. P4 takes the user lock before the sequence
// is computed, so a concurrent attempt waits for a held success instead of colliding on events2_pkey.
func TestSannP4ConcurrentAttemptsSerializePostgres(t *testing.T) {
	f := newSannFixture(t)
	sannP4SetPolicy(t, "sann-p4-annen-org")
	g := f.email(t)
	ctx, cancel := context.WithTimeout(f.ctx, 20*time.Second)
	defer cancel()
	f.ctx = ctx
	const lockID = 435529
	control, err := f.db.DB.Conn(ctx)
	require.NoError(t, err)
	defer control.Close()
	_, err = control.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, lockID)
	require.NoError(t, err)
	defer control.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, lockID)
	_, err = f.db.DB.ExecContext(ctx, `CREATE OR REPLACE FUNCTION eventstore.sann_p4_hold_success() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type='user.human.email.verified' THEN PERFORM pg_advisory_xact_lock(435529); END IF; RETURN NEW; END $$; CREATE TRIGGER sann_p4_hold_success BEFORE INSERT ON eventstore.events2 FOR EACH ROW EXECUTE FUNCTION eventstore.sann_p4_hold_success()`)
	require.NoError(t, err)
	defer func() {
		control.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, lockID)
		cancel()
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		f.db.DB.ExecContext(cleanup, `DROP TRIGGER IF EXISTS sann_p4_hold_success ON eventstore.events2; DROP FUNCTION IF EXISTS eventstore.sann_p4_hold_success()`)
	}()
	var collisions atomic.Int32
	pusher := sannAfterPusher{Pusher: v3.NewEventstore(f.db), after: func(events []eventstore.Event, err error) ([]eventstore.Event, error) {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.ConstraintName == "events2_pkey" {
			collisions.Add(1)
		}
		return events, err
	}}
	f.c.eventstore = sannTestEventstore(pusher, esql.NewPostgres(f.db))
	waiting := func(n int) {
		t.Helper()
		var waiters int
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			require.NoError(t, f.db.DB.QueryRowContext(ctx, `SELECT count(*) FROM pg_locks l JOIN pg_database d ON d.oid=l.database WHERE d.datname=current_database() AND l.locktype='advisory' AND NOT l.granted`).Scan(&waiters))
			if waiters >= n {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		require.Equal(t, n, waiters)
	}
	first := make(chan error, 1)
	go func() { first <- f.verify("email", "a") }()
	waiting(1) // the success holds the P4 user lock after its sequence was assigned
	second := make(chan error, 1)
	go func() { second <- f.verify("email", "wrong") }()
	waiting(2) // the second reservation waits for the user lock, before its sequence is computed
	_, err = control.ExecContext(ctx, `SELECT pg_advisory_unlock($1)`, lockID)
	require.NoError(t, err)
	require.NoError(t, sannResult(t, first))
	require.Error(t, sannResult(t, second))
	require.Zero(t, collisions.Load(), "the P4 lock must prevent the events2_pkey collision")
	require.Equal(t, 2, f.count(t, user.HumanEmailVerificationFailedType, g), "both attempts are counted")
	require.Equal(t, 1, f.verified(t))
	var success, reservation uint64
	require.NoError(t, f.db.DB.QueryRow(`SELECT sequence FROM eventstore.events2 WHERE instance_id=$1 AND aggregate_id=$2 AND event_type=$3`, f.agg.InstanceID, f.agg.ID, user.HumanEmailVerifiedType).Scan(&success))
	require.NoError(t, f.db.DB.QueryRow(`SELECT max(sequence) FROM eventstore.events2 WHERE instance_id=$1 AND aggregate_id=$2 AND event_type=$3`, f.agg.InstanceID, f.agg.ID, user.HumanEmailVerificationFailedType).Scan(&reservation))
	require.Greater(t, reservation, success, "the waiting reservation gets the next sequence after the held success")
}
