package eventstore

import (
	"context"
	"slices"

	"github.com/zitadel/zitadel/internal/api/authz"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/zerrors"
)

// sannEpostTypes are the events that change the e-mail address of a user, current and v1.
var sannEpostTypes = []string{"user.human.email.changed", "user.email.changed"}

// sannEpostGuard denies a user changing the e-mail address on their own account (sann.kart#2938).
// Upstream lets every user do that on every API without the manager permission, and an application that
// matches on a verified address then takes the user for the owner of the new address once it is verified.
// The actor is the user in the pushing context or the creator of the command. Service users and
// administrators changing the address of another user are unchanged, and so is every other own write.
func sannEpostGuard(ctx context.Context, commands []eventstore.Command) error {
	actor := authz.GetCtxData(ctx).UserID
	for _, c := range commands {
		// The guarded types exist only on user aggregates.
		if !slices.Contains(sannEpostTypes, string(c.Type())) {
			continue
		}
		if id := c.Aggregate().ID; id == actor || id == c.Creator() {
			return zerrors.ThrowPermissionDenied(nil, "SANN-EPOST", "Errors.PermissionDenied")
		}
	}
	return nil
}
