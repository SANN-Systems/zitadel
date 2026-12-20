package eventstore

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"

	"github.com/zitadel/zitadel/internal/api/authz"
	"github.com/zitadel/zitadel/internal/database"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/repository/user"
	"github.com/zitadel/zitadel/internal/zerrors"
)

func sannEpostCtx(userID string) context.Context {
	return authz.SetCtxData(context.Background(), authz.CtxData{UserID: userID, OrgID: "sann", ResourceOwner: "sann"})
}

func sannEpostAgg(id string) *eventstore.Aggregate {
	return &eventstore.Aggregate{ID: id, Type: "user", InstanceID: "instance", ResourceOwner: "sann", Version: "v2"}
}

// sannEpostV1Command is a command with the v1 event type, which no upstream constructor writes any more.
type sannEpostV1Command struct{ *eventstore.BaseEvent }

func (sannEpostV1Command) Payload() any                                      { return nil }
func (sannEpostV1Command) UniqueConstraints() []*eventstore.UniqueConstraint { return nil }
func (sannEpostV1Command) Fields() []*eventstore.FieldOperation              { return nil }

func sannEpostDenied(t *testing.T, err error) {
	t.Helper()
	var denied *zerrors.ZitadelError
	if !errors.As(err, &denied) || denied.ID != "SANN-EPOST" || !zerrors.IsPermissionDenied(err) {
		t.Fatalf("want SANN-EPOST permission denied, got %v", err)
	}
}

// sann.kart#2938: a logged-in person must not put another person's address on their own account.
func TestSannEpostGuardDeniesOwnEmailChange(t *testing.T) {
	ctx := sannEpostCtx("person")
	a := sannEpostAgg("person")
	for _, c := range []eventstore.Command{
		user.NewHumanEmailChangedEvent(ctx, a, "offer@example.invalid"),
		sannEpostV1Command{eventstore.NewBaseEventForPush(ctx, a, user.UserV1EmailChangedType)},
	} {
		sannEpostDenied(t, sannEpostGuard(ctx, []eventstore.Command{c}))
	}
}

// UpdateUser and UpdateHumanUser push the address together with other changes. The whole push is denied.
func TestSannEpostGuardDeniesWhenOneCommandInBatchChangesOwnEmail(t *testing.T) {
	ctx := sannEpostCtx("person")
	a := sannEpostAgg("person")
	sannEpostDenied(t, sannEpostGuard(ctx, []eventstore.Command{
		user.NewHumanMFAInitSkippedEvent(ctx, a),
		user.NewHumanEmailChangedEvent(ctx, a, "offer@example.invalid"),
	}))
}

// The pushing context decides also when the command was built without an actor.
func TestSannEpostGuardDeniesCommandPushedByTheUser(t *testing.T) {
	c := user.NewHumanEmailChangedEvent(context.Background(), sannEpostAgg("person"), "offer@example.invalid")
	sannEpostDenied(t, sannEpostGuard(sannEpostCtx("person"), []eventstore.Command{c}))
}

// A command built in the person's own context is denied also when the pushing context has no actor.
func TestSannEpostGuardDeniesCommandCreatedByTheUser(t *testing.T) {
	a := sannEpostAgg("person")
	c := user.NewHumanEmailChangedEvent(sannEpostCtx("person"), a, "offer@example.invalid")
	sannEpostDenied(t, sannEpostGuard(context.Background(), []eventstore.Command{c}))
}

// Service users (Min konto, kart, live, sletting) and administrators change the address of other users.
func TestSannEpostGuardAllowsEmailChangeForOtherUsers(t *testing.T) {
	for _, actor := range []string{"maskinbruker", "administrator"} {
		ctx := sannEpostCtx(actor)
		if err := sannEpostGuard(ctx, []eventstore.Command{user.NewHumanEmailChangedEvent(ctx, sannEpostAgg("person"), "ny@example.invalid")}); err != nil {
			t.Fatalf("%s changing another user's address must pass: %v", actor, err)
		}
	}
}

// Everything else a person does on their own account is unchanged: verification, phone, password, profile.
func TestSannEpostGuardAllowsOtherOwnWrites(t *testing.T) {
	ctx := sannEpostCtx("person")
	a := sannEpostAgg("person")
	for _, c := range []eventstore.Command{
		user.NewHumanEmailVerifiedEvent(ctx, a),
		user.NewHumanEmailCodeAddedEvent(ctx, a, nil, 0, "", false, ""),
		user.NewHumanPhoneChangedEvent(ctx, a, "+12025550101"),
		user.NewHumanPasswordChangedEvent(ctx, a, "hash", false, ""),
		user.NewHumanMFAInitSkippedEvent(ctx, a),
		sannEpostV1Command{eventstore.NewBaseEventForPush(ctx, a, user.HumanProfileChangedType)},
		sannEpostV1Command{eventstore.NewBaseEventForPush(ctx, a, user.UserRemovedType)},
	} {
		if err := sannEpostGuard(ctx, []eventstore.Command{c}); err != nil {
			t.Fatalf("%s on the own account must pass: %v", c.Type(), err)
		}
	}
}

// Setup, projections and system writes have no user in the context.
func TestSannEpostGuardAllowsWritesWithoutActor(t *testing.T) {
	ctx := context.Background()
	if err := sannEpostGuard(ctx, []eventstore.Command{user.NewHumanEmailChangedEvent(ctx, sannEpostAgg("person"), "ny@example.invalid")}); err != nil {
		t.Fatalf("a write without an actor must pass: %v", err)
	}
}

// The list must name the real event types; a typo would silently leave the address open.
func TestSannEpostTypesAreUpstreamTypes(t *testing.T) {
	want := []string{string(user.HumanEmailChangedType), string(user.UserV1EmailChangedType)}
	got := slices.Clone(sannEpostTypes)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("guarded types differ:\n got %v\nwant %v", got, want)
	}
}

// The guard sits in Push, before both write paths, and runs before any SQL.
func TestSannEpostPushDeniesBeforeWriting(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mock.ExpectBegin()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	ctx := sannEpostCtx("person")
	es := NewEventstore(&database.DB{DB: db})
	_, err = es.Push(ctx, tx, user.NewHumanEmailChangedEvent(ctx, sannEpostAgg("person"), "offer@example.invalid"))
	sannEpostDenied(t, err)
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
