package serverauth

import (
	"html"
	"net/http"
	"regexp"
)

// SignInErrorRoute is the SDK's route for the page a failed sign-in lands on
// when the app has no sign-in page of its own, under BasePath:
// /api/auth/error?error=<code>&returnTo=<path>.
//
// Such an app signs in on the hosted page and sets no SignInPath. Without the
// page the failure would land on /login, which the app does not have. The
// page says what to do, chosen by the error's code, and shows the code; it
// never shows the authorization server's description, since anyone can put
// text in a callback URL. The SDK logs the description instead, for the
// developer. The same page, word for word, is @pontive/server's and
// pontive-python's.
const SignInErrorRoute = "error"

const (
	signInAgain = "Sign in again to continue."
	unavailable = "Sign-in is unavailable right now. Try again in a few minutes."
	notFinished = "Something went wrong while finishing your sign-in. Try again."
	// Anything else, a misconfigured app's invalid_scope or unauthorized_client among them.
	signInErrorOtherwise = "This app can't sign you in right now. Contact support."
)

var signInErrorMessages = map[string]string{
	"access_denied":              "Access wasn't granted. Try again, or contact support if it keeps happening.",
	"login_required":             signInAgain,
	"interaction_required":       signInAgain,
	"consent_required":           signInAgain,
	"account_selection_required": signInAgain,
	"invalid_state":              "The sign-in expired or was started in another tab. Try again.",
	"server_error":               unavailable,
	"temporarily_unavailable":    unavailable,
	"exchange_failed":            notFinished,
	"invalid_issuer":             notFinished,
}

var signInErrorCodePattern = regexp.MustCompile(`(?i)^[a-z0-9_.-]{1,64}$`)

const signInErrorStyle = `:root{color-scheme:light dark}` +
	`body{font-family:system-ui,sans-serif;margin:0;min-height:100vh;display:grid;place-items:center}` +
	`main{max-width:26rem;padding:2rem 1.5rem}h1{font-size:1.25rem;margin:0 0 .75rem}` +
	`p{margin:0 0 1.25rem;line-height:1.5}` +
	`a{display:inline-block;padding:.5rem 1rem;border-radius:.375rem;background:#18181b;color:#fff;` +
	`text-decoration:none}` +
	`@media (prefers-color-scheme:dark){a{background:#fafafa;color:#18181b}}small{display:block;opacity:.6}`

// signInErrorCode is the code as the page shows it: an OAuth error code's
// characters only.
func signInErrorCode(code string) string {
	if signInErrorCodePattern.MatchString(code) {
		return code
	}
	return "unknown"
}

// writeSignInErrorPage writes the page for code, its Try again going to
// loginURL (the SDK's login route).
func writeSignInErrorPage(w http.ResponseWriter, code, loginURL string) {
	shown := signInErrorCode(code)
	message, ok := signInErrorMessages[shown]
	if !ok {
		message = signInErrorOtherwise
	}
	body := `<!doctype html><html lang="en"><meta charset="utf-8">` +
		`<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex">` +
		`<title>We couldn't sign you in</title>` +
		`<style>` + signInErrorStyle + `</style>` +
		`<main><h1>We couldn't sign you in</h1><p>` + message + `</p>` +
		`<p><a href="` + html.EscapeString(loginURL) + `">Try again</a></p>` +
		`<small>Error code: ` + html.EscapeString(shown) + `</small></main></html>`

	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(http.StatusBadRequest)
	_, _ = w.Write([]byte(body))
}
