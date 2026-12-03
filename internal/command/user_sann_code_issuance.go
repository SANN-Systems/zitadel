package command

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/zitadel/zitadel/internal/api/authz"
	"github.com/zitadel/zitadel/internal/database"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/repository/user"
	"github.com/zitadel/zitadel/internal/zerrors"
)

func sannV1PublicRequest(ctx context.Context) bool { return authz.GetCtxData(ctx).UserID == "LOGIN" }

// Normal access tokens do not carry IAM role names in CtxData. Read the actual
// instance membership, rather than treating administrators with the same API
// permission as unauthenticated login clients.
func (c *Commands) sannLoginClient(ctx context.Context) (bool, error) {
	data := authz.GetCtxData(ctx)
	if data.UserID == "" {
		return false, nil
	}
	for _, m := range data.SystemMemberships {
		if m.MemberType == authz.MemberTypeIAM && m.InstanceID == authz.GetInstance(ctx).InstanceID() && slices.Contains(m.Roles, domain.RoleIAMLoginClient) {
			return true, nil
		}
	}
	wm, err := c.instanceMemberWriteModelByID(ctx, authz.GetInstance(ctx).InstanceID(), data.UserID)
	if err != nil {
		return false, err
	}
	return wm.State == domain.MemberStateActive && slices.Contains(wm.Roles, domain.RoleIAMLoginClient), nil
}
func sannCodeTooMany() error {
	return zerrors.ThrowPreconditionFailed(nil, "COMMAND-SannForMangeKoder", "Errors.User.Code.TooMany")
}

type sannIssuedCodeWriteModel struct {
	eventstore.WriteModel
	kind  string
	hour  int64
	count uint64
}

func (w *sannIssuedCodeWriteModel) Query() *eventstore.SearchQueryBuilder {
	types := []eventstore.EventType{user.HumanEmailCodeAddedType, user.UserV1EmailCodeAddedType}
	switch w.kind {
	case "init":
		types = []eventstore.EventType{user.HumanInitialCodeAddedType, user.UserV1InitialCodeAddedType}
	case "password":
		types = []eventstore.EventType{user.HumanPasswordCodeAddedType, user.UserV1PasswordCodeAddedType}
	}
	return eventstore.NewSearchQueryBuilder(eventstore.ColumnsEvent).AddQuery().AggregateTypes(user.AggregateType).AggregateIDs(w.AggregateID).EventTypes(types...).Builder()
}
func (w *sannIssuedCodeWriteModel) Reduce() error {
	for _, event := range w.Events {
		var hour int64
		switch e := event.(type) {
		case *user.HumanEmailCodeAddedEvent:
			hour = e.SannPublicHour
		case *user.HumanInitialCodeAddedEvent:
			hour = e.SannPublicHour
		case *user.HumanPasswordCodeAddedEvent:
			hour = e.SannPublicHour
		}
		if hour == w.hour {
			w.count++
		}
	}
	return w.WriteModel.Reduce()
}

// Issuance and its slot commit together. A lost slot gets one fresh read and
// retry. Administrative creation never sets SannPublicHour and never takes a slot.
func (c *Commands) sannPushCode(ctx context.Context, kind string, public bool, cmds ...eventstore.Command) ([]eventstore.Event, error) {
	if !public {
		return c.eventstore.Push(ctx, cmds...)
	}
	cmds = slices.Clone(cmds)
	index := -1
	var setHour func(int64)
	for i, cmd := range cmds {
		switch e := cmd.(type) {
		case *user.HumanEmailCodeAddedEvent:
			index = i
			setHour = func(h int64) { e.SannPublicHour = h }
		case *user.HumanInitialCodeAddedEvent:
			index = i
			setHour = func(h int64) { e.SannPublicHour = h }
		case *user.HumanPasswordCodeAddedEvent:
			index = i
			setHour = func(h int64) { e.SannPublicHour = h }
		}
	}
	if index < 0 {
		return nil, zerrors.ThrowInternal(nil, "COMMAND-SannIngenKode", "Errors.Internal")
	}
	original := cmds[index]
	for attempt := 0; attempt < 2; attempt++ {
		hour := time.Now().UTC().Truncate(time.Hour).Unix()
		wm := &sannIssuedCodeWriteModel{WriteModel: eventstore.WriteModel{AggregateID: original.Aggregate().ID}, kind: kind, hour: hour}
		if err := c.eventstore.FilterToQueryReducer(ctx, wm); err != nil {
			return nil, err
		}
		if wm.count >= 10 {
			return nil, sannCodeTooMany()
		}
		setHour(hour)
		cmds[index] = sannConstraint(original, "sann_code_issued", kind, uint64(hour), wm.count+1)
		events, err := c.sannPushIssuedCode(ctx, hour, cmds...)
		if err == nil {
			return events, nil
		}
		var pgErr *pgconn.PgError
		collision := errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "events2_pkey"
		if !zerrors.IsErrorAlreadyExists(err) && !errors.Is(err, sannHourChanged) && !collision {
			return nil, err
		}
	}
	return nil, sannCodeTooMany()
}

var sannHourChanged = errors.New("code issuance crossed UTC hour")

// Nodes can straddle a clock hour between the read and the write. Roll back
// both the code and its slot if the database timestamp belongs to another hour.
func (c *Commands) sannPushIssuedCode(ctx context.Context, hour int64, cmds ...eventstore.Command) (_ []eventstore.Event, err error) {
	tx, err := c.eventstore.Client().BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	defer func() { err = database.CloseTransaction(tx, err) }()
	events, err := c.eventstore.PushWithClient(ctx, tx, cmds...)
	if err != nil {
		return nil, err
	}
	for _, event := range events {
		switch event.Type() {
		case user.HumanEmailCodeAddedType, user.HumanInitialCodeAddedType, user.HumanPasswordCodeAddedType:
			if event.CreatedAt().UTC().Truncate(time.Hour).Unix() != hour {
				return nil, sannHourChanged
			}
		}
	}
	return events, nil
}
