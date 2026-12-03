package command

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.org/x/text/language"

	"github.com/zitadel/zitadel/internal/api/authz"
	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/database"
	"github.com/zitadel/zitadel/internal/database/postgres"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/eventstore"
	esql "github.com/zitadel/zitadel/internal/eventstore/repository/sql"
	v3 "github.com/zitadel/zitadel/internal/eventstore/v3"
	"github.com/zitadel/zitadel/internal/notification/senders"
	notifmock "github.com/zitadel/zitadel/internal/notification/senders/mock"
	"github.com/zitadel/zitadel/internal/repository/instance"
	"github.com/zitadel/zitadel/internal/repository/org"
	"github.com/zitadel/zitadel/internal/repository/user"
)

type sannBeforeDecrypt struct {
	crypto.EncryptionAlgorithm
	before func()
}

func (a sannBeforeDecrypt) DecryptString(value []byte, key string) (string, error) {
	a.before()
	return a.EncryptionAlgorithm.DecryptString(value, key)
}

type sannFixture struct {
	ctx context.Context
	c   *Commands
	db  *database.DB
	agg *eventstore.Aggregate
	gen crypto.Generator
}

func sannTestEventstore(pusher eventstore.Pusher, querier eventstore.Querier) *eventstore.Eventstore {
	return eventstore.NewEventstore(&eventstore.Config{Pusher: pusher, Querier: querier, MaxRetries: 3})
}

// The fixture accepts only an explicitly named, local, disposable test database.
// No running Zitadel, notification provider or real recipient is involved.
func newSannFixture(t *testing.T) *sannFixture {
	t.Helper()
	dsn := os.Getenv("SANN_CODE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires the isolated Postgres fixture")
	}
	u, err := url.Parse(dsn)
	require.NoError(t, err, "invalid test database URL")
	require.Contains(t, []string{"127.0.0.1", "sann-code-postgres"}, u.Hostname(), "test database must be local")
	require.Equal(t, "/sann_code_test", u.Path, "test database must be disposable")
	bootstrap, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	require.NoError(t, bootstrap.Ping())
	_, err = bootstrap.Exec(`CREATE SCHEMA IF NOT EXISTS eventstore`)
	require.NoError(t, err)
	for _, path := range []string{"initialise/sql/08_events_table.sql", "initialise/sql/10_unique_constraints_table.sql", "setup/70.sql", "setup/81.sql", "setup/28.sql"} {
		ddl, e := os.ReadFile(filepath.Join("../../cmd", path))
		require.NoError(t, e)
		_, e = bootstrap.Exec(strings.ReplaceAll(strings.ReplaceAll(string(ddl), "%s", "INTEGER"), "CREATE TABLE eventstore.fields", "CREATE TABLE IF NOT EXISTS eventstore.fields"))
		require.NoError(t, e, "test schema setup failed")
	}
	require.NoError(t, bootstrap.Close())
	config, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error { return v3.RegisterEventstoreTypes(ctx, conn) }
	pool, err := pgxpool.NewWithConfig(context.Background(), config)
	require.NoError(t, err)
	db := &database.DB{DB: stdlib.OpenDBFromPool(pool), Database: &postgres.Config{Database: "sann_code_test"}}
	t.Cleanup(func() { db.Close(); pool.Close() })
	es := sannTestEventstore(v3.NewEventstore(db), esql.NewPostgres(db))
	instanceID := "sann-code-test/" + t.Name()
	for _, table := range []string{"events2", "unique_constraints", "fields"} {
		_, err = db.DB.Exec("DELETE FROM eventstore."+table+" WHERE instance_id=$1", instanceID)
		require.NoError(t, err)
	}
	ctx := authz.WithInstanceID(context.Background(), instanceID)
	agg := &user.NewAggregate(t.Name(), "sann-org").Aggregate
	agg.InstanceID = instanceID
	// Each test gets its own aggregate; retries and history remain real SQL writes.
	_, err = es.Push(ctx, user.NewHumanAddedEvent(ctx, agg, t.Name(), "Test", "User", "", "", language.English, domain.GenderUnspecified, "test@example.invalid", false))
	require.NoError(t, err)
	return &sannFixture{ctx: ctx, db: db, agg: agg, gen: GetMockSecretGenerator(t), c: &Commands{eventstore: es}}
}

func (f *sannFixture) email(t *testing.T) uint64 {
	t.Helper()
	events, err := f.c.eventstore.Push(f.ctx, user.NewHumanEmailCodeAddedEvent(f.ctx, f.agg, &crypto.CryptoValue{CryptoType: crypto.TypeEncryption, Algorithm: "enc", KeyID: "id", Crypted: []byte("a")}, time.Hour, "", true, ""))
	require.NoError(t, err)
	return events[0].Sequence()
}

func TestSannReservationBeforeComparisonPostgres(t *testing.T) {
	f := newSannFixture(t)
	g := f.email(t)
	compared := false
	alg := sannBeforeDecrypt{EncryptionAlgorithm: f.gen.Alg(), before: func() {
		compared = true
		var count int
		err := f.db.DB.QueryRow(`SELECT count(*) FROM eventstore.unique_constraints WHERE instance_id=$1 AND unique_type='sann_code_attempt'`, f.agg.InstanceID).Scan(&count)
		require.NoError(t, err)
		require.Equal(t, 1, count, "comparison must have a committed reservation")
	}}
	gen := crypto.NewEncryptionGenerator(crypto.GeneratorConfig{Expiry: time.Hour}, alg)
	_, err := f.c.VerifyHumanEmail(f.ctx, f.agg.ID, "wrong", f.agg.ResourceOwner, "", "", gen)
	require.Error(t, err)
	require.True(t, compared, "a live code must reach comparison after reservation")
	var generation uint64
	err = f.db.DB.QueryRow(`SELECT (payload->>'sannGeneration')::bigint FROM eventstore.events2 WHERE instance_id=$1 AND aggregate_id=$2 AND event_type=$3 ORDER BY sequence DESC LIMIT 1`, f.agg.InstanceID, f.agg.ID, user.HumanEmailVerificationFailedType).Scan(&generation)
	require.NoError(t, err)
	require.Equal(t, g, generation, "reservation must identify the issuing event")
}

type sannPusher struct {
	eventstore.Pusher
	before func(context.Context, database.ContextQueryExecuter, []eventstore.Command)
}

func (p sannPusher) Push(ctx context.Context, client database.ContextQueryExecuter, cmds ...eventstore.Command) ([]eventstore.Event, error) {
	if p.before != nil {
		p.before(ctx, client, cmds)
	}
	return p.Pusher.Push(ctx, client, cmds...)
}
func (f *sannFixture) intercept(before func(context.Context, database.ContextQueryExecuter, []eventstore.Command)) {
	f.c.eventstore = sannTestEventstore(sannPusher{Pusher: v3.NewEventstore(f.db), before: before}, esql.NewPostgres(f.db))
}

// No sequence collision: the invalidation commits after any preflight check,
// immediately before the success push. A check before Push cannot pass this test.
func TestSannT10InvalidationBeforePushPostgres(t *testing.T) {
	for _, v2 := range []bool{false, true} {
		t.Run(map[bool]string{false: "v1", true: "v2"}[v2], func(t *testing.T) {
			f := newSannFixture(t)
			f.email(t)
			injected := false
			f.intercept(func(ctx context.Context, _ database.ContextQueryExecuter, cmds []eventstore.Command) {
				if injected || cmds[0].Type() != user.HumanEmailVerifiedType {
					return
				}
				injected = true
				_, err := v3.NewEventstore(f.db).Push(ctx, nil, user.NewHumanEmailChangedEvent(ctx, f.agg, "new@example.invalid"))
				require.NoError(t, err)
			})
			var err error
			if v2 {
				_, err = f.c.verifyUserEmailWithGenerator(f.ctx, f.agg.ID, "a", f.gen)
			} else {
				_, err = f.c.VerifyHumanEmail(f.ctx, f.agg.ID, "a", f.agg.ResourceOwner, "", "", f.gen)
			}
			require.ErrorContains(t, err, "COMMAND-SannKodeBrukt")
			require.True(t, injected, "must reach success push after comparison")
			model, err := f.c.emailWriteModel(f.ctx, f.agg.ID, f.agg.ResourceOwner)
			require.NoError(t, err)
			require.Equal(t, domain.EmailAddress("new@example.invalid"), model.Email)
			require.False(t, model.IsEmailVerified, "rollback must preserve unverified replacement address")
		})
	}
}

type sannLoginPaths struct{}

func (sannLoginPaths) DefaultEmailCodeURLTemplate(context.Context) string {
	return "https://example.invalid/email"
}
func (sannLoginPaths) DefaultPasswordSetURLTemplate(context.Context) string {
	return "https://example.invalid/password"
}
func (sannLoginPaths) DefaultPasskeySetURLTemplate(context.Context) string {
	return "https://example.invalid/passkey"
}
func (sannLoginPaths) DefaultDomainClaimedURLTemplate(context.Context) string {
	return "https://example.invalid/domain"
}
func (f *sannFixture) passwords(t *testing.T) {
	t.Helper()
	f.c.userEncryption = f.gen.Alg()
	f.c.userPasswordHasher = mockPasswordHasher("x")
	f.c.checkPermission = func(context.Context, string, string, string) error { return nil }
	f.c.tarpit = func(context.Context, uint64) {}
	f.c.loginPaths = sannLoginPaths{}
	f.c.newEncryptedCode = mockEncryptedCode("a", time.Hour)
	oa := &org.NewAggregate(f.agg.ResourceOwner).Aggregate
	oa.InstanceID = f.agg.InstanceID
	_, err := f.c.eventstore.Push(f.ctx, org.NewPasswordComplexityPolicyAddedEvent(f.ctx, oa, 1, false, false, false, false), org.NewLockoutPolicyAddedEvent(f.ctx, oa, 0, 0, false), user.NewHumanPasswordChangedEvent(f.ctx, f.agg, "$plain$x$old-password", false, ""))
	require.NoError(t, err)
}
func (f *sannFixture) issue(t *testing.T, kind string) uint64 {
	t.Helper()
	value := &crypto.CryptoValue{CryptoType: crypto.TypeEncryption, Algorithm: "enc", KeyID: "id", Crypted: []byte("a")}
	var cmd eventstore.Command
	switch kind {
	case "init":
		cmd = user.NewHumanInitialCodeAddedEvent(f.ctx, f.agg, value, time.Hour, "")
	case "password":
		cmd = user.NewHumanPasswordCodeAddedEvent(f.ctx, f.agg, value, time.Hour, domain.NotificationTypeEmail, "", "")
	default:
		return f.email(t)
	}
	events, err := f.c.eventstore.Push(f.ctx, cmd)
	require.NoError(t, err)
	return events[0].Sequence()
}
func (f *sannFixture) verify(kind, code string) error {
	switch kind {
	case "init":
		return f.c.HumanVerifyInitCode(f.ctx, f.agg.ID, f.agg.ResourceOwner, code, "", "", f.gen)
	case "password":
		_, err := f.c.SetPasswordWithVerifyCode(f.ctx, f.agg.ResourceOwner, f.agg.ID, code, "new-password", "", false)
		return err
	case "update":
		return f.c.ChangeUserHuman(f.ctx, &ChangeHuman{ID: f.agg.ID, ResourceOwner: f.agg.ResourceOwner, Password: &Password{PasswordCode: code, Password: "new-password"}}, f.gen.Alg())
	case "email-v2":
		_, err := f.c.verifyUserEmailWithGenerator(f.ctx, f.agg.ID, code, f.gen)
		return err
	default:
		_, err := f.c.VerifyHumanEmail(f.ctx, f.agg.ID, code, f.agg.ResourceOwner, "", "", f.gen)
		return err
	}
}
func TestSannT3InitAndPasswordsPostgres(t *testing.T) {
	for _, kind := range []string{"init", "password", "update", "mixed"} {
		t.Run(kind, func(t *testing.T) {
			f := newSannFixture(t)
			f.passwords(t)
			issue := kind
			if kind == "update" || kind == "mixed" {
				issue = "password"
			}
			f.issue(t, issue)
			for i := 0; i < 5; i++ {
				path := kind
				if kind == "mixed" {
					path = "password"
					if i >= 3 {
						path = "update"
					}
				}
				require.Error(t, f.verify(path, "wrong"))
			}
			path := kind
			if kind == "mixed" {
				path = "update"
			}
			require.ErrorContains(t, f.verify(path, "a"), "COMMAND-SannKodeBrukt")
		})
	}
}

func TestSannT2ReplacementPostgres(t *testing.T) {
	for _, kind := range []string{"email", "email-v2", "init", "password", "update"} {
		t.Run(kind, func(t *testing.T) {
			f := newSannFixture(t)
			f.passwords(t)
			issue := kind
			if kind == "email-v2" {
				issue = "email"
			}
			if kind == "update" {
				issue = "password"
			}
			f.issue(t, issue)
			for i := 0; i < 5; i++ {
				require.Error(t, f.verify(kind, "wrong"))
			}
			require.ErrorContains(t, f.verify(kind, "a"), "COMMAND-SannKodeBrukt")
			f.issue(t, issue)
			require.NoError(t, f.verify(kind, "a"), "a new generation must have fresh attempts")
			f.issue(t, issue)
			require.NoError(t, f.verify(kind, "a"), "a generation after success must also work")
		})
	}
}
func TestSannT3SecondAttemptAndCombinedUpdatePostgres(t *testing.T) {
	for _, combined := range []bool{false, true} {
		t.Run(map[bool]string{false: "second-attempt", true: "combined-email-and-password"}[combined], func(t *testing.T) {
			f := newSannFixture(t)
			f.passwords(t)
			f.issue(t, "password")
			require.Error(t, f.verify("password", "wrong"))
			change := &ChangeHuman{ID: f.agg.ID, ResourceOwner: f.agg.ResourceOwner, Password: &Password{PasswordCode: "a", Password: "new-password"}}
			if combined {
				change.Email = &Email{Address: "new@example.invalid", Verified: true}
			}
			require.NoError(t, f.c.ChangeUserHuman(f.ctx, change, f.gen.Alg()))
			model, err := f.c.passwordWriteModel(f.ctx, f.agg.ID, f.agg.ResourceOwner)
			require.NoError(t, err)
			require.Equal(t, "$plain$x$new-password", model.EncodedHash)
		})
	}
}
// Fra v4.20.5 laster upstream bare passordsjekkene etter siste nullstilling av feiltelleren.
// Forsøkene per kode hører til kodens generasjon og skal telles videre etter en vellykket passordsjekk.
func TestSannT3PasswordCheckKeepsCodeAttemptsPostgres(t *testing.T) {
	for _, kind := range []string{"password", "update"} {
		t.Run(kind, func(t *testing.T) {
			f := newSannFixture(t)
			f.passwords(t)
			f.issue(t, "password")
			for i := 0; i < 3; i++ {
				require.Error(t, f.verify(kind, "wrong"))
			}
			_, err := f.c.eventstore.Push(f.ctx, user.NewHumanPasswordCheckSucceededEvent(f.ctx, f.agg, nil))
			require.NoError(t, err)
			for i := 0; i < 2; i++ {
				require.Error(t, f.verify(kind, "wrong"))
			}
			require.ErrorContains(t, f.verify(kind, "a"), "COMMAND-SannKodeBrukt")
		})
	}
}

func TestSannT4PublicIssuancePostgres(t *testing.T) {
	for _, kind := range []string{"email", "init", "password"} {
		t.Run(kind, func(t *testing.T) {
			f := newSannFixture(t)
			f.passwords(t)
			f.issue(t, kind)
			privileged := f.ctx
			f.ctx = authz.SetCtxData(f.ctx, authz.CtxData{UserID: "LOGIN", OrgID: f.agg.ResourceOwner})
			issue := func() error {
				switch kind {
				case "init":
					_, err := f.c.ResendInitialMail(f.ctx, f.agg.ID, "", f.agg.ResourceOwner, f.gen, "")
					return err
				case "password":
					_, err := f.c.RequestSetPassword(f.ctx, f.agg.ID, f.agg.ResourceOwner, domain.NotificationTypeEmail, "")
					return err
				default:
					_, err := f.c.CreateHumanEmailVerificationCode(f.ctx, f.agg.ID, f.agg.ResourceOwner, f.gen, "")
					return err
				}
			}
			for i := 0; i < 10; i++ {
				require.NoError(t, issue())
			}
			require.ErrorContains(t, issue(), "COMMAND-SannForMangeKoder")
			f.ctx = privileged
			require.NoError(t, issue(), "administrative issuance is exempt from the public limit")
		})
	}
}

// The provider owns both the code and its expiry. Neither path may require a
// local encrypted code or reject the provider's valid result on local expiry.
func TestSannExternalSMSPasswordContractPostgres(t *testing.T) {
	for _, kind := range []string{"password", "update"} {
		t.Run(kind, func(t *testing.T) {
			f := newSannFixture(t)
			f.passwords(t)
			_, err := f.c.eventstore.Push(f.ctx, user.NewHumanPasswordCodeAddedEvent(f.ctx, f.agg, nil, time.Nanosecond, domain.NotificationTypeSms, "", "mock-provider"), user.NewHumanPasswordCodeSentEvent(f.ctx, f.agg, &senders.CodeGeneratorInfo{ID: "mock-provider", VerificationID: "mock-verification"}))
			require.NoError(t, err)
			verifier := notifmock.NewMockCodeGenerator(gomock.NewController(t))
			verifier.EXPECT().VerifyCode("mock-verification", "a").Return(nil).Times(1)
			f.c.phoneCodeVerifier = func(_ context.Context, id string) (senders.CodeGenerator, error) {
				require.Equal(t, "mock-provider", id)
				return verifier, nil
			}
			require.NoError(t, f.verify(kind, "a"))
		})
	}
}
func TestSannT4LoginClientRolePostgres(t *testing.T) {
	for _, role := range []string{domain.RoleIAMLoginClient, "IAM_OWNER"} {
		for _, kind := range []string{"email", "password"} {
			t.Run(role+"/"+kind, func(t *testing.T) {
				f := newSannFixture(t)
				f.passwords(t)
				f.issue(t, kind)
				ia := &instance.NewAggregate(f.agg.InstanceID).Aggregate
				ia.InstanceID = f.agg.InstanceID
				_, err := f.c.eventstore.Push(f.ctx, instance.NewMemberAddedEvent(f.ctx, ia, "test-client", role))
				require.NoError(t, err)
				f.ctx = authz.SetCtxData(f.ctx, authz.CtxData{UserID: "test-client", OrgID: f.agg.ResourceOwner})
				issue := func() error {
					if kind == "email" {
						_, e := f.c.sendUserEmailCodeWithGenerator(f.ctx, f.agg.ID, f.gen, true, "", false)
						return e
					}
					_, _, e := f.c.requestPasswordReset(f.ctx, f.agg.ID, true, "", domain.NotificationTypeEmail)
					return e
				}
				for i := 0; i < 10; i++ {
					require.NoError(t, issue())
				}
				err = issue()
				if role == domain.RoleIAMLoginClient {
					require.ErrorContains(t, err, "COMMAND-SannForMangeKoder")
				} else {
					require.NoError(t, err, "administrators must not use public slots")
				}
			})
		}
	}
}

type sannQuerier struct {
	eventstore.Querier
	after func(*eventstore.SearchQueryBuilder)
}

func (q sannQuerier) FilterToReducer(ctx context.Context, query *eventstore.SearchQueryBuilder, r eventstore.Reducer) error {
	err := q.Querier.FilterToReducer(ctx, query, r)
	if err == nil && q.after != nil {
		q.after(query)
	}
	return err
}

type sannAfterPusher struct {
	eventstore.Pusher
	after func([]eventstore.Event, error) ([]eventstore.Event, error)
}

func (p sannAfterPusher) Push(ctx context.Context, client database.ContextQueryExecuter, cmds ...eventstore.Command) ([]eventstore.Event, error) {
	events, err := p.Pusher.Push(ctx, client, cmds...)
	return p.after(events, err)
}
func (f *sannFixture) hold(t *testing.T, stage, kind string) (<-chan struct{}, func()) {
	t.Helper()
	ready, release := make(chan struct{}), make(chan struct{})
	var held atomic.Bool
	wait := func() {
		close(ready)
		select {
		case <-release:
		case <-f.ctx.Done():
		}
	}
	var q eventstore.Querier = esql.NewPostgres(f.db)
	var p eventstore.Pusher = v3.NewEventstore(f.db)
	if stage == "read" {
		typ := user.HumanEmailCodeAddedType
		if kind == "password" {
			typ = user.HumanPasswordCodeAddedType
		}
		if kind == "init" {
			typ = user.HumanInitialCodeAddedType
		}
		q = sannQuerier{Querier: q, after: func(query *eventstore.SearchQueryBuilder) {
			if len(query.GetQueries()) > 0 && slices.Contains(query.GetQueries()[0].GetEventTypes(), typ) && held.CompareAndSwap(false, true) {
				wait()
			}
		}}
	} else {
		p = sannAfterPusher{Pusher: p, after: func(events []eventstore.Event, err error) ([]eventstore.Event, error) {
			if err == nil && len(events) > 0 && (events[0].Type() == user.HumanEmailVerificationFailedType || events[0].Type() == user.HumanInitializedCheckFailedType || events[0].Type() == user.HumanPasswordCodeCheckFailedType) && held.CompareAndSwap(false, true) {
				wait()
			}
			return events, err
		}}
	}
	f.c.eventstore = sannTestEventstore(p, q)
	return ready, func() { close(release) }
}
func sannReady(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatal("test barrier was not reached")
	}
}
func sannResult(t *testing.T, ch <-chan error) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("held call did not finish")
		return nil
	}
}
func (f *sannFixture) count(t *testing.T, typ eventstore.EventType, g uint64) int {
	t.Helper()
	var count int
	err := f.db.DB.QueryRow(`SELECT count(*) FROM eventstore.events2 WHERE instance_id=$1 AND aggregate_id=$2 AND event_type=$3 AND (payload->>'sannGeneration')::bigint=$4`, f.agg.InstanceID, f.agg.ID, typ, g).Scan(&count)
	require.NoError(t, err)
	return count
}
func TestSannT10DelayedGenerationsPostgres(t *testing.T) {
	for _, lastSlot := range []bool{false, true} {
		t.Run(map[bool]string{false: "old-A-cannot-charge-B", true: "old-slot-five-stays-reserved"}[lastSlot], func(t *testing.T) {
			f := newSannFixture(t)
			ctx, cancel := context.WithTimeout(f.ctx, 20*time.Second)
			defer cancel()
			f.ctx = ctx
			a := f.email(t)
			if lastSlot {
				for i := 0; i < 4; i++ {
					require.Error(t, f.verify("email", "wrong"))
				}
			}
			var comparisons atomic.Int32
			f.gen = crypto.NewEncryptionGenerator(crypto.GeneratorConfig{Expiry: time.Hour}, sannBeforeDecrypt{EncryptionAlgorithm: f.gen.Alg(), before: func() { comparisons.Add(1) }})
			ready, release := f.hold(t, "read", "email")
			result := make(chan error, 1)
			go func() { result <- f.verify("email", "wrong") }()
			sannReady(t, ready)
			if lastSlot {
				require.Error(t, f.verify("email", "wrong"))
			}
			b := f.email(t)
			release()
			require.Error(t, sannResult(t, result))
			require.Equal(t, int32(1), comparisons.Load(), "a lost slot must not compare; an old generation takes only its own slot")
			expected := 1
			if lastSlot {
				expected = 5
			}
			require.Equal(t, expected, f.count(t, user.HumanEmailVerificationFailedType, a))
			require.Zero(t, f.count(t, user.HumanEmailVerificationFailedType, b))
			for i := 0; i < 4; i++ {
				require.Error(t, f.verify("email", "wrong"))
			}
			require.NoError(t, f.verify("email", "a"), "B must retain all five slots")
		})
	}
}
func TestSannT10ConsumedWhileReservedPostgres(t *testing.T) {
	f := newSannFixture(t)
	ctx, cancel := context.WithTimeout(f.ctx, 20*time.Second)
	defer cancel()
	f.ctx = ctx
	f.email(t)
	ready, release := f.hold(t, "reserved", "email")
	result := make(chan error, 1)
	go func() { result <- f.verify("email", "a") }()
	sannReady(t, ready)
	require.NoError(t, f.verify("email", "a"))
	release()
	require.ErrorContains(t, sannResult(t, result), "COMMAND-SannKodeBrukt")
	var count int
	err := f.db.DB.QueryRow(`SELECT count(*) FROM eventstore.events2 WHERE instance_id=$1 AND event_type=$2`, f.agg.InstanceID, user.HumanEmailVerifiedType).Scan(&count)
	require.NoError(t, err)
	require.Equal(t, 1, count)
}
func TestSannT10PasswordChangedWhileHeldPostgres(t *testing.T) {
	for _, path := range []string{"password", "update"} {
		for _, stage := range []string{"read", "reserved"} {
			for _, change := range []string{"old-password", "administrator", "update"} {
				t.Run(path+"/"+stage+"/"+change, func(t *testing.T) {
					f := newSannFixture(t)
					f.passwords(t)
					f.issue(t, "password")
					ctx, cancel := context.WithTimeout(f.ctx, 20*time.Second)
					defer cancel()
					f.ctx = ctx
					ready, release := f.hold(t, stage, "password")
					result := make(chan error, 1)
					go func() { result <- f.verify(path, "a") }()
					sannReady(t, ready)
					var err error
					switch change {
					case "old-password":
						_, err = f.c.ChangePassword(f.ctx, f.agg.ResourceOwner, f.agg.ID, "old-password", "changed-password", "", false)
					case "administrator":
						_, err = f.c.SetPassword(f.ctx, f.agg.ResourceOwner, f.agg.ID, "changed-password", false)
					default:
						err = f.c.ChangeUserHuman(f.ctx, &ChangeHuman{ID: f.agg.ID, ResourceOwner: f.agg.ResourceOwner, Password: &Password{Password: "changed-password"}}, f.gen.Alg())
					}
					require.NoError(t, err)
					release()
					require.ErrorContains(t, sannResult(t, result), "COMMAND-SannKodeBrukt")
					wm, err := f.c.passwordWriteModel(f.ctx, f.agg.ID, f.agg.ResourceOwner)
					require.NoError(t, err)
					require.Equal(t, "$plain$x$changed-password", wm.EncodedHash)
				})
			}
		}
	}
}
func TestSannT10OtherInvalidationsPostgres(t *testing.T) {
	for _, kind := range []string{"email", "email-v2", "init", "password", "update"} {
		for _, change := range []string{"locked", "deactivated", "removed", "email-changed", "new-code"} {
			t.Run(kind+"/"+change, func(t *testing.T) {
				f := newSannFixture(t)
				f.passwords(t)
				issue := kind
				if kind == "email-v2" {
					issue = "email"
				}
				if kind == "update" {
					issue = "password"
				}
				f.issue(t, issue)
				ctx, cancel := context.WithTimeout(f.ctx, 20*time.Second)
				defer cancel()
				f.ctx = ctx
				ready, release := f.hold(t, "reserved", issue)
				result := make(chan error, 1)
				go func() { result <- f.verify(kind, "a") }()
				sannReady(t, ready)
				var cmd eventstore.Command
				switch change {
				case "locked":
					cmd = user.NewUserLockedEvent(f.ctx, f.agg)
				case "deactivated":
					cmd = user.NewUserDeactivatedEvent(f.ctx, f.agg)
				case "removed":
					cmd = user.NewUserRemovedEvent(f.ctx, f.agg, f.agg.ID, nil, false)
				case "email-changed":
					cmd = user.NewHumanEmailChangedEvent(f.ctx, f.agg, "new@example.invalid")
				default:
					f.issue(t, issue)
				}
				if cmd != nil {
					_, err := f.c.eventstore.Push(f.ctx, cmd)
					require.NoError(t, err)
				}
				release()
				require.ErrorContains(t, sannResult(t, result), "COMMAND-SannKodeBrukt")
			})
		}
	}
}

// Pause the real INSERT after PostgreSQL has assigned its sequence. A lock
// commits at that exact sequence, forcing events2_pkey, rollback and a new TX.
func TestSannT10Events2PrimaryKeyRetryPostgres(t *testing.T) {
	if os.Getenv("SANN_P4_POLICY") != "" {
		// With a P4 policy the held success owns the user lock, so the forced events2_pkey
		// collision cannot happen. TestSannP4ConcurrentAttemptsSerializePostgres covers this case.
		t.Skip("T10 variant 8 runs only without SANN_P4_POLICY")
	}
	f := newSannFixture(t)
	g := f.email(t)
	ctx, cancel := context.WithTimeout(f.ctx, 20*time.Second)
	defer cancel()
	f.ctx = ctx
	const lockID = 435528
	control, err := f.db.DB.Conn(ctx)
	require.NoError(t, err)
	defer control.Close()
	_, err = control.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, lockID)
	require.NoError(t, err)
	defer control.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, lockID)
	_, err = f.db.DB.ExecContext(ctx, `CREATE OR REPLACE FUNCTION eventstore.sann_hold_success() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type='user.human.email.verified' THEN PERFORM pg_advisory_xact_lock(435528); END IF; RETURN NEW; END $$; CREATE TRIGGER sann_hold_success BEFORE INSERT ON eventstore.events2 FOR EACH ROW EXECUTE FUNCTION eventstore.sann_hold_success()`)
	require.NoError(t, err)
	defer func() {
		control.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, lockID)
		cancel()
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		f.db.DB.ExecContext(cleanup, `DROP TRIGGER IF EXISTS sann_hold_success ON eventstore.events2; DROP FUNCTION IF EXISTS eventstore.sann_hold_success()`)
	}()
	var collisions, successPushes, comparisons atomic.Int32
	f.gen = crypto.NewEncryptionGenerator(crypto.GeneratorConfig{Expiry: time.Hour}, sannBeforeDecrypt{EncryptionAlgorithm: f.gen.Alg(), before: func() { comparisons.Add(1) }})
	wrapped := sannPusher{Pusher: v3.NewEventstore(f.db), before: func(_ context.Context, _ database.ContextQueryExecuter, cmds []eventstore.Command) {
		if cmds[0].Type() == user.HumanEmailVerifiedType {
			successPushes.Add(1)
		}
	}}
	pusher := sannAfterPusher{Pusher: wrapped, after: func(events []eventstore.Event, err error) ([]eventstore.Event, error) {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.ConstraintName == "events2_pkey" {
			collisions.Add(1)
		}
		return events, err
	}}
	f.c.eventstore = sannTestEventstore(pusher, esql.NewPostgres(f.db))
	result := make(chan error, 1)
	go func() { result <- f.verify("email", "a") }()
	waiters := 0
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		err = f.db.DB.QueryRowContext(ctx, `SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND objid=$1 AND NOT granted`, lockID).Scan(&waiters)
		require.NoError(t, err)
		if waiters > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	require.Equal(t, 1, waiters, "success must be paused after sequence assignment")
	_, err = f.c.eventstore.Push(ctx, user.NewUserLockedEvent(ctx, f.agg))
	require.NoError(t, err)
	_, err = control.ExecContext(ctx, `SELECT pg_advisory_unlock($1)`, lockID)
	require.NoError(t, err)
	require.ErrorContains(t, sannResult(t, result), "COMMAND-SannKodeBrukt")
	require.Equal(t, int32(1), collisions.Load(), "must observe the real events2_pkey conflict")
	require.Equal(t, int32(2), successPushes.Load(), "must retry success with a new transaction")
	require.Equal(t, int32(1), comparisons.Load(), "retry must not compare or reserve again")
	require.Equal(t, 1, f.count(t, user.HumanEmailVerificationFailedType, g), "retry must reuse the first reservation")
	var successes int
	err = f.db.DB.QueryRow(`SELECT count(*) FROM eventstore.events2 WHERE instance_id=$1 AND event_type=$2`, f.agg.InstanceID, user.HumanEmailVerifiedType).Scan(&successes)
	require.NoError(t, err)
	require.Zero(t, successes)
}

type sannEventTime struct {
	eventstore.Event
	created time.Time
}

func (e sannEventTime) CreatedAt() time.Time { return e.created }
func TestSannT4HourRolloverPostgres(t *testing.T) {
	f := newSannFixture(t)
	f.passwords(t)
	calls := 0
	p := sannAfterPusher{Pusher: v3.NewEventstore(f.db), after: func(events []eventstore.Event, err error) ([]eventstore.Event, error) {
		calls++
		if err == nil && calls == 1 {
			events[0] = sannEventTime{Event: events[0], created: events[0].CreatedAt().Add(time.Hour)}
		}
		return events, err
	}}
	f.c.eventstore = sannTestEventstore(p, esql.NewPostgres(f.db))
	f.ctx = authz.SetCtxData(f.ctx, authz.CtxData{UserID: "LOGIN", OrgID: f.agg.ResourceOwner})
	_, err := f.c.CreateHumanEmailVerificationCode(f.ctx, f.agg.ID, f.agg.ResourceOwner, f.gen, "")
	require.NoError(t, err)
	require.Equal(t, 2, calls, "an issuance that crossed its hour must roll back and reserve in the current hour")
	var count int
	err = f.db.DB.QueryRow(`SELECT count(*) FROM eventstore.events2 WHERE instance_id=$1 AND event_type=$2`, f.agg.InstanceID, user.HumanEmailCodeAddedType).Scan(&count)
	require.NoError(t, err)
	require.Equal(t, 1, count)
}

func TestSannT4StaleIssuanceCountPostgres(t *testing.T) {
	f := newSannFixture(t)
	f.passwords(t)
	f.ctx = authz.SetCtxData(f.ctx, authz.CtxData{UserID: "LOGIN", OrgID: f.agg.ResourceOwner})
	issue := func() error {
		_, err := f.c.CreateHumanEmailVerificationCode(f.ctx, f.agg.ID, f.agg.ResourceOwner, f.gen, "")
		return err
	}
	for i := 0; i < 9; i++ {
		require.NoError(t, issue())
	}
	ctx, cancel := context.WithTimeout(f.ctx, 20*time.Second)
	defer cancel()
	f.ctx = ctx
	ready, release := make(chan struct{}), make(chan struct{})
	var held atomic.Bool
	q := sannQuerier{Querier: esql.NewPostgres(f.db), after: func(query *eventstore.SearchQueryBuilder) {
		types := query.GetQueries()[0].GetEventTypes()
		if len(types) == 2 && slices.Contains(types, user.HumanEmailCodeAddedType) && held.CompareAndSwap(false, true) {
			close(ready)
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
	}}
	f.c.eventstore = sannTestEventstore(v3.NewEventstore(f.db), q)
	result := make(chan error, 1)
	go func() { result <- issue() }()
	sannReady(t, ready)
	require.NoError(t, issue())
	close(release)
	require.ErrorContains(t, sannResult(t, result), "COMMAND-SannForMangeKoder")
	var count int
	err := f.db.DB.QueryRow(`SELECT count(*) FROM eventstore.events2 WHERE instance_id=$1 AND event_type=$2`, f.agg.InstanceID, user.HumanEmailCodeAddedType).Scan(&count)
	require.NoError(t, err)
	require.Equal(t, 10, count)
}
func TestSannMissingAndExpiredCodesDoNotReservePostgres(t *testing.T) {
	for _, kind := range []string{"email-v2", "password", "update"} {
		for _, expired := range []bool{false, true} {
			t.Run(kind+map[bool]string{false: "/missing", true: "/expired"}[expired], func(t *testing.T) {
				f := newSannFixture(t)
				f.passwords(t)
				if expired {
					value := &crypto.CryptoValue{CryptoType: crypto.TypeEncryption, Algorithm: "enc", KeyID: "id", Crypted: []byte("a")}
					var cmd eventstore.Command = user.NewHumanEmailCodeAddedEvent(f.ctx, f.agg, value, time.Nanosecond, "", true, "")
					if kind != "email-v2" {
						cmd = user.NewHumanPasswordCodeAddedEvent(f.ctx, f.agg, value, time.Nanosecond, domain.NotificationTypeEmail, "", "")
					}
					_, err := f.c.eventstore.Push(f.ctx, cmd)
					require.NoError(t, err)
				}
				require.Error(t, f.verify(kind, "a"))
				var count int
				err := f.db.DB.QueryRow(`SELECT count(*) FROM eventstore.unique_constraints WHERE instance_id=$1 AND unique_type='sann_code_attempt'`, f.agg.InstanceID).Scan(&count)
				require.NoError(t, err)
				require.Zero(t, count, "unusable local codes must be rejected before reserving")
			})
		}
	}
}
func TestSannT10PhoneChangeInvalidatesPasswordPostgres(t *testing.T) {
	for _, path := range []string{"password", "update"} {
		t.Run(path, func(t *testing.T) {
			f := newSannFixture(t)
			f.passwords(t)
			f.issue(t, "password")
			ctx, cancel := context.WithTimeout(f.ctx, 20*time.Second)
			defer cancel()
			f.ctx = ctx
			ready, release := f.hold(t, "reserved", "password")
			result := make(chan error, 1)
			go func() { result <- f.verify(path, "a") }()
			sannReady(t, ready)
			_, err := f.c.eventstore.Push(f.ctx, user.NewHumanPhoneChangedEvent(f.ctx, f.agg, domain.PhoneNumber("+12025550123")))
			require.NoError(t, err)
			release()
			require.ErrorContains(t, sannResult(t, result), "COMMAND-SannKodeBrukt")
		})
	}
}
