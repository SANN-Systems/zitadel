package user

import (
	"context"

	"github.com/zitadel/zitadel/internal/eventstore"
)

const HumanPasswordCodeCheckFailedType = passwordEventPrefix + "code.check.failed"

type HumanPasswordCodeCheckFailedEvent struct {
	*eventstore.BaseEvent `json:"-"`
	SannGeneration        uint64 `json:"sannGeneration,omitempty"`
}

func (e *HumanPasswordCodeCheckFailedEvent) SetBaseEvent(base *eventstore.BaseEvent) {
	e.BaseEvent = base
}
func (e *HumanPasswordCodeCheckFailedEvent) Payload() interface{} { return e }
func (e *HumanPasswordCodeCheckFailedEvent) UniqueConstraints() []*eventstore.UniqueConstraint {
	return nil
}
func NewHumanPasswordCodeCheckFailedEvent(ctx context.Context, agg *eventstore.Aggregate, g uint64) *HumanPasswordCodeCheckFailedEvent {
	return &HumanPasswordCodeCheckFailedEvent{BaseEvent: eventstore.NewBaseEventForPush(ctx, agg, HumanPasswordCodeCheckFailedType), SannGeneration: g}
}
func init() {
	eventstore.RegisterFilterEventMapper(AggregateType, HumanPasswordCodeCheckFailedType, eventstore.GenericEventMapper[HumanPasswordCodeCheckFailedEvent])
}
