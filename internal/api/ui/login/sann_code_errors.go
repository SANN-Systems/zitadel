package login

import (
	"errors"

	"github.com/zitadel/zitadel/internal/zerrors"
)

// Sann (patch 0003): the v1 pages show the lockout and the hourly limit from the command
// layer (patch 0001) with the texts decided in K1245. All other errors stay masked as upstream.
const (
	sannCodeExhaustedID = "COMMAND-SannKodeBrukt"
	sannTooManyCodesID  = "COMMAND-SannForMangeKoder"
)

func sannErrorID(err error) string {
	var zErr *zerrors.ZitadelError
	if errors.As(err, &zErr) {
		return zErr.ID
	}
	return ""
}

// sannCodeCheckError replaces upstream's fixed "invalid code" after a failed code check.
func sannCodeCheckError(err error, id string) error {
	if sannErrorID(err) == sannCodeExhaustedID {
		return err
	}
	return zerrors.ThrowInvalidArgument(nil, id, "Errors.User.Code.Invalid")
}

// sannResendError handles non-internal errors when a new code is requested. Upstream hides
// them to not leak information. Only the hourly limit is shown, as in login v2.
func sannResendError(err error) error {
	if sannErrorID(err) == sannTooManyCodesID {
		return err
	}
	return nil
}

// sannLinkExhaustedKey is the lockout text for the password code page (K1245 2a). The code
// there comes from the link in "Forgot password" or the invitation, not from a code to type.
const sannLinkExhaustedKey = "Errors.User.Code.LinkExhausted"

// sannLinkCheckError is sannCodeCheckError for the password code page, with the link text.
func sannLinkCheckError(err error, id string) error {
	shown := sannCodeCheckError(err, id)
	if sannErrorID(shown) == sannCodeExhaustedID {
		return zerrors.ThrowPreconditionFailed(nil, sannCodeExhaustedID, sannLinkExhaustedKey)
	}
	return shown
}
