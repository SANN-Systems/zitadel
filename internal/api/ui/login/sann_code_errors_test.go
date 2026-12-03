package login

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/language"

	"github.com/zitadel/zitadel/internal/api/authz"
	"github.com/zitadel/zitadel/internal/i18n"
	"github.com/zitadel/zitadel/internal/renderer"
	"github.com/zitadel/zitadel/internal/zerrors"
)

// The texts are the ones decided in K1245 and added to the ZITADEL namespace by patch 0001.
// The v1 pages localize errors from the LOGIN namespace, so the same texts must be there.
var sannV1Texts = map[string]map[string]string{
	"Errors.User.Code.Exhausted": {
		"en": "This code no longer works. Request a new code.",
		"ja": "Koden virker ikke lenger. Be om en ny kode.",
	},
	// The password code page: the code comes from the link in "Forgot password" or the invitation (K1245 2a).
	"Errors.User.Code.LinkExhausted": {
		"en": "This link no longer works. Use Reset Password, or ask for a new invitation.",
		"ja": "Lenken virker ikke lenger. Bruk Glemt passord, eller be om en ny invitasjon.",
	},
	"Errors.User.Code.TooMany": {
		"en": "Too many codes requested. Try again at the start of the next hour.",
		"ja": "Du har bedt om for mange koder. Prøv igjen neste klokketime.",
	},
	"Errors.User.Code.Invalid": {
		"en": "Code is invalid",
		"ja": "Koden er ugyldig", // patch 0004: Norwegian instead of Japanese
	},
}

// sannV1Message returns what a v1 page shows for err, through the same path as getBaseData.
func sannV1Message(t *testing.T, err error, lang string) (string, string) {
	t.Helper()
	i18n.MustLoadSupportedLanguagesFromDir() // as at startup
	l := &Login{renderer: &Renderer{Renderer: &renderer.Renderer{}}}
	r := httptest.NewRequest("POST", "/ui/login/", nil)
	r = r.WithContext(authz.NewMockContext("instance", "org", "", authz.WithMockDefaultLanguage(language.English)))
	r.Header.Set("Accept-Language", lang)
	id, msg, _ := l.getErrorMessage(r, err)
	return id, msg
}

func sannCommandErrors() map[string]error {
	return map[string]error{
		"exhausted":     zerrors.ThrowPreconditionFailed(nil, "COMMAND-SannKodeBrukt", "Errors.User.Code.Exhausted"),
		"too many":      zerrors.ThrowPreconditionFailed(nil, "COMMAND-SannForMangeKoder", "Errors.User.Code.TooMany"),
		"invalid":       zerrors.ThrowInvalidArgument(nil, "COMMAND-Gdsgs", "Errors.User.Code.Invalid"),
		"conflict":      zerrors.ThrowInvalidArgument(nil, "COMMAND-SannKodeKonflikt", "Errors.User.Code.Invalid"),
		"not found":     zerrors.ThrowPreconditionFailed(nil, "COMMAND-2M9fs", "Errors.User.Code.NotFound"),
		"expired":       zerrors.ThrowPreconditionFailed(nil, "CODE-QvUQ4P", "Errors.User.Code.Expired"),
		"user missing":  zerrors.ThrowNotFound(nil, "COMMAND-sd3fs", "Errors.User.NotFound"),
		"unknown error": assert.AnError,
	}
}

// One row per v1 handler: the upstream error ID it shows for a wrong code, the mapping and
// lockout text for the code check, and how the resend result reaches the page. Upstream
// rendered nil on the password page even for internal errors, so only the mapped error may
// be rendered there.
var sannV1Handlers = []struct {
	name, file, check, resend, fallbackID, resendCall string
	checkCall, exhaustedKey                           string
	checkError                                        func(error, string) error
}{
	{"init user (start code)", "init_user_handler.go", "checkUserInitCode", "resendUserInit", "LOGIN-lk3os", "err = sannResendError(err)", "sannCodeCheckError", "Errors.User.Code.Exhausted", sannCodeCheckError},
	{"mail verify (email code)", "mail_verify_handler.go", "checkMailCode", "handleMailVerificationCheck", "LOGIN-WSdsg", "err = sannResendError(err)", "sannCodeCheckError", "Errors.User.Code.Exhausted", sannCodeCheckError},
	{"init password (password code)", "init_password_handler.go", "checkPWCode", "resendPasswordSet", "LOGIN-as3k2", `"", sannResendError(err))`, "sannLinkCheckError", "Errors.User.Code.LinkExhausted", sannLinkCheckError},
}

func TestSannV1CodeCheckMessage(t *testing.T) {
	for _, h := range sannV1Handlers {
		for name, cmdErr := range sannCommandErrors() {
			t.Run(h.name+"/"+name, func(t *testing.T) {
				shown := h.checkError(cmdErr, h.fallbackID)
				for _, lang := range []string{"en", "ja"} {
					id, msg := sannV1Message(t, shown, lang)
					if name == "exhausted" {
						assert.Equal(t, "COMMAND-SannKodeBrukt", id)
						assert.Equal(t, sannV1Texts[h.exhaustedKey][lang], msg)
						continue
					}
					assert.Equal(t, h.fallbackID, id)
					assert.Equal(t, sannV1Texts["Errors.User.Code.Invalid"][lang], msg)
				}
			})
		}
	}
}

func TestSannV1ResendMessage(t *testing.T) {
	for _, h := range sannV1Handlers {
		for name, cmdErr := range sannCommandErrors() {
			t.Run(h.name+"/"+name, func(t *testing.T) {
				shown := sannResendError(cmdErr)
				if name != "too many" {
					assert.NoError(t, shown, "resend must keep hiding errors other than the hourly limit")
					return
				}
				require.Error(t, shown, "the hourly limit must reach the user")
				for _, lang := range []string{"en", "ja"} {
					id, msg := sannV1Message(t, shown, lang)
					assert.Equal(t, "COMMAND-SannForMangeKoder", id)
					assert.Equal(t, sannV1Texts["Errors.User.Code.TooMany"][lang], msg)
				}
			})
		}
	}
}

// sannFuncSource returns the printed body of a function in a handler file.
func sannFuncSource(t *testing.T, file, name string) string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, file, nil, 0)
	require.NoError(t, err)
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != name {
			continue
		}
		var buf bytes.Buffer
		require.NoError(t, printer.Fprint(&buf, fset, fn.Body))
		return buf.String()
	}
	require.Failf(t, "function not found", "%s in %s", name, file)
	return ""
}

// The handlers depend on concrete command and query types, so the call sites are pinned here:
// each handler passes the command error through the Sann mapping instead of a fixed error.
func TestSannV1HandlersUseMapping(t *testing.T) {
	for _, h := range sannV1Handlers {
		t.Run(h.name, func(t *testing.T) {
			check := sannFuncSource(t, h.file, h.check)
			assert.Contains(t, check, h.checkCall+`(err, "`+h.fallbackID+`")`)
			assert.NotContains(t, check, "Errors.User.Code.Invalid")

			resend := sannFuncSource(t, h.file, h.resend)
			assert.Contains(t, resend, h.resendCall)
			assert.NotContains(t, resend, "err = nil")
			assert.Equal(t, 1, strings.Count(resend, "sannResendError("))
			assert.NotContains(t, resend, `"", nil)`, "the resend result must be rendered")
		})
	}
}
