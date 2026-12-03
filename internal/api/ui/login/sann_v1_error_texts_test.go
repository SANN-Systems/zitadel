package login

import (
	"errors"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"

	"github.com/zitadel/zitadel/internal/zerrors"
)

// Sann (patch 0004): nb is not a Zitadel language, so the Norwegian texts live in the ja slot.
// Zitadel's own v1 error texts in ja were Japanese. They are replaced with Norwegian that says
// the same as the English original. Sann's own texts from patch 0001/0003 are not part of the list.
var sannV1NorwegianErrors = map[string]string{
	"Errors.Internal":                                "Det oppstod en intern feil",
	"Errors.AuthRequest.NotFound":                    "Fant ikke autentiseringsforespørselen",
	"Errors.AuthRequest.UserAgentNotCorresponding":   "Brukeragenten samsvarer ikke",
	"Errors.AuthRequest.UserAgentNotFound":           "Fant ikke brukeragent-ID-en",
	"Errors.AuthRequest.TokenNotFound":               "Fant ikke tokenet",
	"Errors.AuthRequest.RequestTypeNotSupported":     "Forespørselstypen støttes ikke",
	"Errors.AuthRequest.MissingParameters":           "Påkrevde parametere mangler",
	"Errors.User.NotFound":                           "Fant ikke brukeren",
	"Errors.User.AlreadyExists":                      "Brukeren finnes allerede",
	"Errors.User.Inactive":                           "Brukeren er inaktiv",
	"Errors.User.NotFoundOnOrg":                      "Fant ikke brukeren i den valgte organisasjonen",
	"Errors.User.NotAllowedOrg":                      "Brukeren er ikke medlem av den påkrevde organisasjonen",
	"Errors.User.NotMatchingUserID":                  "Brukeren samsvarer ikke med brukeren i autentiseringsforespørselen",
	"Errors.User.UserIDMissing":                      "Bruker-ID-en er tom",
	"Errors.User.Invalid":                            "Ugyldige brukerdata",
	"Errors.User.DomainNotAllowedAsUsername":         "Domenet er allerede reservert og kan ikke brukes",
	"Errors.User.NotAllowedToLink":                   "Brukeren har ikke lov til å kobles til en ekstern innloggingsleverandør",
	"Errors.User.Profile.NotFound":                   "Fant ikke profilen",
	"Errors.User.Profile.NotChanged":                 "Profilen er ikke endret",
	"Errors.User.Profile.Empty":                      "Profilen er tom",
	"Errors.User.Profile.FirstNameEmpty":             "Fornavnet i profilen er tomt",
	"Errors.User.Profile.LastNameEmpty":              "Etternavnet i profilen er tomt",
	"Errors.User.Profile.IDMissing":                  "Profil-ID-en mangler",
	"Errors.User.Email.NotFound":                     "Fant ikke e-postadressen",
	"Errors.User.Email.Invalid":                      "E-postadressen er ugyldig",
	"Errors.User.Email.AlreadyVerified":              "E-postadressen er allerede bekreftet",
	"Errors.User.Email.NotChanged":                   "E-postadressen er ikke endret",
	"Errors.User.Email.Empty":                        "E-postadressen er tom",
	"Errors.User.Email.IDMissing":                    "E-post-ID-en mangler",
	"Errors.User.Phone.NotFound":                     "Fant ikke telefonnummeret",
	"Errors.User.Phone.Invalid":                      "Telefonnummeret er ugyldig",
	"Errors.User.Phone.AlreadyVerified":              "Telefonnummeret er allerede bekreftet",
	"Errors.User.Phone.Empty":                        "Telefonnummeret er tomt",
	"Errors.User.Phone.NotChanged":                   "Telefonnummeret er ikke endret",
	"Errors.User.Address.NotFound":                   "Fant ikke adressen",
	"Errors.User.Address.NotChanged":                 "Adressen er ikke endret",
	"Errors.User.Username.AlreadyExists":             "Brukernavnet er allerede i bruk",
	"Errors.User.Username.Reserved":                  "Brukernavnet er allerede i bruk",
	"Errors.User.Username.Empty":                     "Brukernavnet er tomt",
	"Errors.User.Password.ConfirmationWrong":         "Passordbekreftelsen er feil",
	"Errors.User.Password.Empty":                     "Passordet er tomt",
	"Errors.User.Password.Invalid":                   "Passordet er ugyldig",
	"Errors.User.Password.InvalidAndLocked":          "Passordet er ugyldig og brukeren er låst. Kontakt administratoren din.",
	"Errors.User.Password.NotChanged":                "Det nye passordet kan ikke være det samme som det nåværende passordet ditt",
	"Errors.User.UsernameOrPassword.Invalid":         "Brukernavnet eller passordet er ugyldig",
	"Errors.User.PasswordComplexityPolicy.NotFound":  "Fant ikke passordreglene",
	"Errors.User.PasswordComplexityPolicy.MinLength": "Passordet er for kort",
	"Errors.User.PasswordComplexityPolicy.HasLower":  "Passordet må inneholde en liten bokstav",
	"Errors.User.PasswordComplexityPolicy.HasUpper":  "Passordet må inneholde en stor bokstav",
	"Errors.User.PasswordComplexityPolicy.HasNumber": "Passordet må inneholde et tall",
	"Errors.User.PasswordComplexityPolicy.HasSymbol": "Passordet må inneholde et symbol",
	"Errors.User.Code.Expired":                       "Koden er utløpt",
	"Errors.User.Code.Invalid":                       "Koden er ugyldig",
	"Errors.User.Code.Empty":                         "Koden er tom",
	"Errors.User.Code.CryptoCodeNil":                 "Kryptokoden mangler",
	"Errors.User.Code.NotFound":                      "Fant ikke koden",
	"Errors.User.Code.GeneratorAlgNotSupported":      "Generatoralgoritmen støttes ikke",
	"Errors.User.EmailVerify.UserIDEmpty":            "Bruker-ID-en er tom",
	"Errors.User.ExternalData.CouldNotRead":          "Eksterne data kunne ikke leses riktig",
	"Errors.User.MFA.NoProviders":                    "Ingen tilgjengelige leverandører for flerfaktorautentisering",
	"Errors.User.MFA.OTP.AlreadyReady":               "Flerfaktor-OTP (engangspassord) er allerede satt opp",
	"Errors.User.MFA.OTP.NotExisting":                "Flerfaktor-OTP (engangspassord) finnes ikke",
	"Errors.User.MFA.OTP.InvalidCode":                "Ugyldig kode",
	"Errors.User.MFA.OTP.Reused":                     "Denne koden er allerede brukt. Vent på en ny kode",
	"Errors.User.MFA.OTP.NotReady":                   "Flerfaktor-OTP (engangspassord) er ikke klar",
	"Errors.User.Locked":                             "Brukeren er låst",
	"Errors.User.SomethingWentWrong":                 "Noe gikk galt",
	"Errors.User.NotActive":                          "Brukeren er ikke aktiv",
	"Errors.User.ExternalIDP.IDPTypeNotImplemented":  "IDP-typen er ikke implementert",
	"Errors.User.ExternalIDP.NotAllowed":             "Den eksterne innloggingsleverandøren er ikke tillatt",
	"Errors.User.ExternalIDP.IDPConfigIDEmpty":       "Identitetsleverandør-ID-en er tom",
	"Errors.User.ExternalIDP.ExternalUserIDEmpty":    "Den eksterne bruker-ID-en er tom",
	"Errors.User.ExternalIDP.UserDisplayNameEmpty":   "Visningsnavnet til brukeren er tomt",
	"Errors.User.ExternalIDP.NoExternalUserData":     "Mottok ingen eksterne brukerdata",
	"Errors.User.ExternalIDP.CreationNotAllowed":     "Denne leverandøren tillater ikke at en ny bruker opprettes",
	"Errors.User.ExternalIDP.LinkingNotAllowed":      "Denne leverandøren tillater ikke at en bruker kobles",
	"Errors.User.ExternalIDP.NoOptionAllowed":        "Denne leverandøren tillater verken oppretting eller kobling. Kontakt administratoren din.",
	"Errors.User.ExternalIDP.LoginFailedSwitchLocal": "Innloggingen hos den eksterne IDP-en mislyktes. Går tilbake til lokal innlogging.\n\nFeildetaljer: {{.Details}}\n",
	"Errors.User.GrantRequired":                      "Innlogging er ikke mulig. Brukeren må ha minst én tildeling i applikasjonen. Kontakt administratoren din.",
	"Errors.User.ProjectRequired":                    "Innlogging er ikke mulig. Prosjektet må være tildelt organisasjonen til brukeren. Kontakt administratoren din.",
	"Errors.IdentityProvider.InvalidConfig":          "Oppsettet for identitetsleverandøren er ugyldig",
	"Errors.IAM.LockoutPolicy.NotExisting":           "Låsereglene finnes ikke",
	"Errors.Org.LoginPolicy.RegistrationNotAllowed":  "Registrering er ikke tillatt",
	"Errors.DeviceAuth.NotExisting":                  "Brukerkoden finnes ikke",
}

// Sann's own texts (K1245). Their wording is checked per language in sann_code_errors_test.go.
var sannV1OwnErrorTexts = []string{"Errors.User.Code.Exhausted", "Errors.User.Code.LinkExhausted", "Errors.User.Code.TooMany"}

var sannJapaneseScript = regexp.MustCompile(`[\p{Han}\p{Hiragana}\p{Katakana}]`)

// sannErrorLeaves reads the Errors tree of a v1 language file from disk, keyed by its message ID.
func sannErrorLeaves(t *testing.T, lang string) map[string]string {
	t.Helper()
	data, err := os.ReadFile("static/i18n/" + lang + ".yaml")
	require.NoError(t, err)
	var doc map[string]interface{}
	require.NoError(t, yaml.Unmarshal(data, &doc))
	leaves := map[string]string{}
	var walk func(prefix string, node interface{})
	walk = func(prefix string, node interface{}) {
		switch v := node.(type) {
		case map[string]interface{}:
			for key, child := range v {
				walk(prefix+"."+key, child)
			}
		case string:
			leaves[prefix] = v
		default:
			require.Failf(t, "unexpected value", "%s in %s.yaml", prefix, lang)
		}
	}
	walk("Errors", doc["Errors"])
	return leaves
}

// The file check catches a missing or Japanese text without regenerating the embedded files.
func TestSannV1ErrorTextsInFile(t *testing.T) {
	ja, en := sannErrorLeaves(t, "ja"), sannErrorLeaves(t, "en")
	assert.Equal(t, slices.Sorted(maps.Keys(en)), slices.Sorted(maps.Keys(ja)), "ja must have the same error keys as en")
	for _, key := range sannV1OwnErrorTexts {
		assert.Contains(t, ja, key)
		assert.NotContains(t, sannV1NorwegianErrors, key, "Sann's own texts are not part of patch 0004")
	}
	for _, key := range slices.Sorted(maps.Keys(ja)) {
		assert.NotRegexp(t, sannJapaneseScript, ja[key], "%s is still Japanese", key)
		if expected, ok := sannV1NorwegianErrors[key]; ok {
			assert.Equal(t, expected, ja[key], key)
		} else {
			assert.Contains(t, sannV1OwnErrorTexts, key, "%s is neither translated nor a Sann text", key)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(sannV1NorwegianErrors)) {
		if assert.Contains(t, ja, key, "%s is missing in ja", key) {
			assert.NotEqual(t, en[key], ja[key], "%s in ja must not be the English text", key)
		}
	}
}

// The page check runs through the embedded files and the same path as getBaseData.
func TestSannV1ErrorTextsShown(t *testing.T) {
	en := sannErrorLeaves(t, "en")
	details := errors.New("sann-detalj")
	expand := func(text string) string { return strings.ReplaceAll(text, "{{.Details}}", details.Error()) }
	for _, key := range slices.Sorted(maps.Keys(sannV1NorwegianErrors)) {
		t.Run(key, func(t *testing.T) {
			err := zerrors.ThrowInvalidArgument(details, "LOGIN-SannTekst", key)
			_, ja := sannV1Message(t, err, "ja")
			assert.Equal(t, expand(sannV1NorwegianErrors[key]), ja)
			assert.NotRegexp(t, sannJapaneseScript, ja)
			_, english := sannV1Message(t, err, "en")
			assert.Equal(t, expand(en[key]), english, "en.yaml is unchanged")
		})
	}
}
