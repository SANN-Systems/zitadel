package command

import (
	"context"
	"strings"
	"testing"
	"time"

	"go.uber.org/mock/gomock"
	"golang.org/x/text/language"

	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/eventstore/repository/mock"
	"github.com/zitadel/zitadel/internal/repository/user"
)

// T1: replay a live generation and five reservations through both email entry points.
func TestSannT1EmailExhausted(t *testing.T) {
	for _, v2 := range []bool{false, true} {
		t.Run(map[bool]string{false: "v1", true: "v2"}[v2], func(t *testing.T) {
			ctx := context.Background()
			agg := &user.NewAggregate("sann-user", "sann-org").Aggregate
			added := eventFromEventPusher(user.NewHumanAddedEvent(ctx, agg, "sann-user", "Test", "User", "", "", language.English, domain.GenderUnspecified, "test@example.invalid", false))
			issued := eventFromEventPusherWithCreationDateNow(user.NewHumanEmailCodeAddedEvent(ctx, agg, &crypto.CryptoValue{CryptoType: crypto.TypeEncryption, Algorithm: "enc", KeyID: "id", Crypted: []byte("a")}, time.Hour, "", true, ""))
			issued.Seq = 10
			events := []eventstore.Event{added, issued}
			for i := 0; i < 5; i++ {
				failed := eventFromEventPusher(user.NewHumanEmailVerificationFailedEvent(ctx, agg))
				failed.Seq = uint64(11 + i)
				failed.Data = []byte(`{"sannGeneration":10}`)
				events = append(events, failed)
			}
			c := &Commands{eventstore: expectEventstore(expectFilter(events...), func(m *mock.MockRepository) {
				m.MockPusher.EXPECT().Push(gomock.Any(), gomock.Any(), gomock.Any()).Return([]eventstore.Event{eventFromEventPusher(user.NewHumanEmailVerifiedEvent(ctx, agg))}, nil).MaxTimes(1)
			})(t)}
			gen := GetMockSecretGenerator(t)
			var err error
			if v2 {
				_, err = c.verifyUserEmailWithGenerator(ctx, "sann-user", "a", gen)
			} else {
				_, err = c.VerifyHumanEmail(ctx, "sann-user", "a", "sann-org", "", "", gen)
			}
			if err == nil || !strings.Contains(err.Error(), "COMMAND-SannKodeBrukt") {
				t.Fatal("expected exhausted code error")
			}
		})
	}
}
