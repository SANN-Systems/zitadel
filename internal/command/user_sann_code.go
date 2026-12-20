package command

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/database"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/repository/user"
	"github.com/zitadel/zitadel/internal/zerrors"
)

const sannCodeAttempts = 5

type sannCodeState struct {
	Generation uint64
	Attempts   uint64
}

type sannCode struct {
	state                  sannCodeState
	aggregate              *eventstore.Aggregate
	kind                   string
	created                time.Time
	expiry                 time.Duration
	encrypted              *crypto.CryptoValue
	provider, verification string
}

func sannEmailCode(wm *HumanEmailWriteModel) sannCode {
	return sannCode{state: wm.sannCodeState, aggregate: UserAggregateFromWriteModel(&wm.WriteModel), kind: "email", created: wm.CodeCreationDate, expiry: wm.CodeExpiry, encrypted: wm.Code}
}

func sannCodeExhausted() error {
	return zerrors.ThrowPreconditionFailed(nil, "COMMAND-SannKodeBrukt", "Errors.User.Code.Exhausted")
}

// Constraints are transaction metadata, never event payload. Their keys remain
// reserved after a replacement or successful use, including for delayed callers.
type sannConstrainedCommand struct {
	eventstore.Command
	constraint *eventstore.UniqueConstraint
}

func (c sannConstrainedCommand) UniqueConstraints() []*eventstore.UniqueConstraint {
	return append(c.Command.UniqueConstraints(), c.constraint)
}
func sannConstraint(cmd eventstore.Command, typ, kind string, g, k uint64) eventstore.Command {
	key := fmt.Sprintf("%s/%s/%d/%d", hex.EncodeToString([]byte(cmd.Aggregate().ID)), kind, g, k)
	return sannConstrainedCommand{Command: cmd, constraint: eventstore.NewAddEventUniqueConstraint(typ, key, "Errors.User.Code.Invalid")}
}
func sannReservation(ctx context.Context, code sannCode) eventstore.Command {
	var cmd eventstore.Command
	switch code.kind {
	case "init":
		e := user.NewHumanInitializedCheckFailedEvent(ctx, code.aggregate)
		e.SannGeneration = code.state.Generation
		cmd = e
	case "password":
		cmd = user.NewHumanPasswordCodeCheckFailedEvent(ctx, code.aggregate, code.state.Generation)
	default:
		e := user.NewHumanEmailVerificationFailedEvent(ctx, code.aggregate)
		e.SannGeneration = code.state.Generation
		cmd = e
	}
	return sannConstraint(cmd, "sann_code_attempt", code.kind, code.state.Generation, code.state.Attempts+1)
}

func (c *Commands) sannVerifyCode(ctx context.Context, current sannCode, code string, alg crypto.EncryptionAlgorithm) error {
	if current.provider == "" {
		if current.encrypted == nil {
			return zerrors.ThrowPreconditionFailed(nil, "COMMAND-2M9fs", "Errors.User.Code.NotFound")
		}
		if crypto.IsCodeExpired(current.created, current.expiry) {
			return zerrors.ThrowPreconditionFailed(nil, "CODE-QvUQ4P", "Errors.User.Code.Expired")
		}
	}
	if current.state.Attempts >= sannCodeAttempts {
		return sannCodeExhausted()
	}
	if _, err := c.eventstore.Push(ctx, sannReservation(ctx, current)); err != nil {
		if zerrors.IsErrorAlreadyExists(err) {
			return zerrors.ThrowInvalidArgument(nil, "COMMAND-SannKodeKonflikt", "Errors.User.Code.Invalid")
		}
		return err
	}
	// Recheck expiry after reserving. Provider codes retain the provider's lifetime
	// and nil-local-code contract; verifyCode delegates both checks to the provider.
	if current.provider == "" && crypto.IsCodeExpired(current.created, current.expiry) {
		return zerrors.ThrowPreconditionFailed(nil, "CODE-QvUQ4P", "Errors.User.Code.Expired")
	}
	return verifyCode(ctx, current.created, current.expiry, current.encrypted, current.provider, current.verification, code, alg, c.phoneCodeVerifier)
}

func sannInvalidatingEvents(kind string) []eventstore.EventType {
	types := []eventstore.EventType{user.UserLockedType, user.UserDeactivatedType, user.UserRemovedType}
	switch kind {
	case "init":
		types = append(types, user.HumanInitialCodeAddedType, user.UserV1InitialCodeAddedType, user.HumanInitializedCheckSucceededType, user.UserV1InitializedCheckSucceededType, user.HumanEmailChangedType, user.UserV1EmailChangedType)
	case "password":
		types = append(types, user.HumanPasswordCodeAddedType, user.UserV1PasswordCodeAddedType, user.HumanPasswordChangedType, user.UserV1PasswordChangedType, user.HumanEmailChangedType, user.UserV1EmailChangedType, user.HumanPhoneChangedType, user.UserV1PhoneChangedType, user.HumanPhoneRemovedType, user.UserV1PhoneRemovedType)
	case "email":
		types = append(types, user.HumanEmailCodeAddedType, user.UserV1EmailCodeAddedType, user.HumanEmailVerifiedType, user.UserV1EmailVerifiedType, user.HumanEmailChangedType, user.UserV1EmailChangedType)
	}
	return types
}

// The exclusive interval ends at the FIRST event in our push, so a combined
// UpdateHumanUser may change email/phone and password in the same transaction.
// Competing transactions cannot slip into this interval: they collide on the
// aggregate's events2_pkey, and the losing transaction retries from a new snapshot.
func (c *Commands) sannPushSuccess(ctx context.Context, code sannCode, cmds ...eventstore.Command) ([]eventstore.Event, error) {
	for attempt := 0; attempt < 3; attempt++ {
		events, err := c.sannPushSuccessOnce(ctx, code, cmds...)
		if err == nil {
			return events, nil
		}
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23505" || pgErr.ConstraintName != "events2_pkey" {
			return nil, err
		}
		// The reservation and comparison belong to this invocation, not this retry.
	}
	return nil, sannCodeExhausted()
}
func (c *Commands) sannPushSuccessOnce(ctx context.Context, code sannCode, cmds ...eventstore.Command) (_ []eventstore.Event, err error) {
	tx, err := c.eventstore.Client().BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	defer func() { err = database.CloseTransaction(tx, err) }()
	events, err := c.eventstore.PushWithClient(ctx, tx, cmds...)
	if err != nil {
		return nil, err
	}
	first := ^uint64(0)
	for _, e := range events {
		aggregate := e.Aggregate()
		if aggregate.ID == code.aggregate.ID && aggregate.Type == code.aggregate.Type && aggregate.InstanceID == code.aggregate.InstanceID && e.Sequence() < first {
			first = e.Sequence()
		}
	}
	if first == ^uint64(0) {
		return nil, zerrors.ThrowInternal(nil, "COMMAND-SannIngenSuksess", "Errors.Internal")
	}
	var invalid bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM eventstore.events2 WHERE instance_id=$1 AND aggregate_type=$2 AND aggregate_id=$3 AND sequence>$4 AND sequence<$5 AND event_type=ANY($6))`, code.aggregate.InstanceID, code.aggregate.Type, code.aggregate.ID, code.state.Generation, first, database.TextArray[eventstore.EventType](sannInvalidatingEvents(code.kind))).Scan(&invalid)
	if err != nil {
		return nil, err
	}
	if invalid {
		return nil, sannCodeExhausted()
	}
	return events, nil
}

func sannInitCode(wm *HumanInitCodeWriteModel) sannCode {
	return sannCode{state: wm.sannCodeState, aggregate: UserAggregateFromWriteModel(&wm.WriteModel), kind: "init", created: wm.CodeCreationDate, expiry: wm.CodeExpiry, encrypted: wm.Code}
}
func sannPasswordCode(wm *HumanPasswordWriteModel) sannCode {
	return sannCode{state: wm.sannCodeState, aggregate: UserAggregateFromWriteModel(&wm.WriteModel), kind: "password", created: wm.CodeCreationDate, expiry: wm.CodeExpiry, encrypted: wm.Code, provider: wm.GeneratorID, verification: wm.VerificationID}
}
func sannV2PasswordCode(wm *UserV2WriteModel) sannCode {
	return sannCode{state: wm.PasswordCodeState, aggregate: UserAggregateFromWriteModel(&wm.WriteModel), kind: "password", created: wm.PasswordCodeCreationDate, expiry: wm.PasswordCodeExpiry, encrypted: wm.PasswordCode, provider: wm.PasswordCodeGeneratorID, verification: wm.PasswordCodeVerificationID}
}

// Preserve each existing endpoint's invalid-code error contract. The newly
// exhausted-code error must retain its own ID for login v1/v2 translations.
func sannVerificationError(err error, id string) error {
	if err == nil || errors.Is(err, sannCodeExhausted()) {
		return err
	}
	return zerrors.ThrowInvalidArgument(err, id, "Errors.User.Code.Invalid")
}
