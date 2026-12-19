package serverauth

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/internal/urlx"
)

// Configuration errors New returns, for errors.Is.
var (
	ErrMissingIssuer         = errors.New("serverauth: Issuer is required (set it, or PONTIVE_ISSUER; `npx pontive@latest init` creates a development instance and writes it to .env.local)")
	ErrMissingClientID       = errors.New("serverauth: ClientID is required (set it, or PONTIVE_CLIENT_ID)")
	ErrMissingSessionSecret  = errors.New("serverauth: SessionSecret is required with a ClientSecret (set it, or PONTIVE_SESSION_SECRET)")
	ErrSessionSecretTooShort = errors.New("serverauth: SessionSecret must be at least 32 characters")
	ErrInvalidBaseURL        = errors.New("serverauth: BaseURL is not an absolute http(s) URL")
	ErrInvalidMode           = errors.New("serverauth: IframeSafe and PreviewCallback take auto, always or never")
	ErrMissingAPIResource    = errors.New("serverauth: API.Resource is required, the API's identifier (set it, or the variable you read it from)")
	ErrInvalidAPIScope       = errors.New("serverauth: API.Scopes holds a value that is not a scope")
	ErrInvalidProxyHops      = errors.New("serverauth: ProxyHops must be a whole number, 1 or more (set it, or PONTIVE_PROXY_HOPS)")
)

// API is an API of yours the app calls: a registered API (pontive-spec 44).
// Sign-in names it as the RFC 8707 resource and asks for its Scopes beside
// the others, so the session's access token is addressed to it (aud its
// identifier) and is refreshed for it. Send Session.AccessToken to the API
// as Authorization: Bearer. One API per sign-in.
type API struct {
	// Resource is the API's identifier, exactly as registered, such as
	// api://acme. Required.
	Resource string
	// Scopes are the API's scopes to ask for, such as []string{"read"}.
	Scopes []string
}

// Mode is IframeSafe's and PreviewCallback's setting.
type Mode string

// The Mode values. The zero value is ModeAuto.
const (
	ModeAuto   Mode = "auto"
	ModeAlways Mode = "always"
	ModeNever  Mode = "never"
)

// Defaults for the Config fields left empty.
const (
	DefaultScopes        = "openid email profile pontive:me:read pontive:me:manage"
	DefaultBasePath      = "/api/auth"
	DefaultAuthPath      = "/__pontive"
	DefaultSignInPath    = "/login"
	DefaultSignUpPath    = "/signup"
	DefaultAfterSignIn   = "/"
	DefaultAfterSignOut  = "/"
	DefaultCookieName    = "pontive_session"
	DefaultSessionMaxAge = 7 * 24 * time.Hour
	DefaultRefreshSkew   = 60 * time.Second
	DefaultProxyHops     = 1
)

// Config is what an app tells the SDK. Whether ClientSecret is set picks the
// mode, and nothing else does:
//
//   - With a secret (a confidential app, web): the server holds the whole
//     session in a sealed cookie, signs users in through its own routes, and
//     refreshes in middleware. Needs SessionSecret.
//   - Without one (a public app, spa or native): the browser SDK signs
//     users in and is the only thing that refreshes. The server reads the
//     access token cookie the auth server keeps current, through the auth
//     proxy, and sends a lapsed page navigation through the auth server's
//     session handshake.
//
// Issuer, ClientID, ClientSecret, SessionSecret and ProxyHops fall back to
// PONTIVE_ISSUER, PONTIVE_CLIENT_ID, PONTIVE_CLIENT_SECRET,
// PONTIVE_SESSION_SECRET and PONTIVE_PROXY_HOPS when empty; a value set here
// always wins. Every other field's zero value is the default the SDK picks
// for everyone.
type Config struct {
	// Issuer is the Pontive auth domain, such as https://acme.auth.us.pontive.com.
	Issuer string
	// ClientID is the app's id (app_…).
	ClientID string
	// ClientSecret is a confidential app's secret. It is sent on every token
	// call, and is what lets the app hold its refresh token on its server.
	ClientSecret string
	// SessionSecret encrypts the session cookie: at least 32 characters.
	// Rotating it signs everyone out. Required with a ClientSecret.
	SessionSecret string
	// BaseURL is the app's public origin, such as https://app.acme.com. Set it
	// behind a proxy or in a container, where the request's own URL names the
	// address the server binds to. Without it the origin comes from
	// X-Forwarded-Proto and X-Forwarded-Host, then the request.
	BaseURL string
	// AuthPath is, without a ClientSecret, where the auth proxy serves the auth
	// server on this app's origin. Default /__pontive.
	AuthPath string
	// Scopes requested at sign-in. Default "openid email profile pontive:me:read pontive:me:manage":
	// what a new app allows. offline_access only if the app allows it; without
	// it the session bounds the refresh token.
	Scopes string
	// API is the API of yours the app signs in for, if any: its access
	// tokens are then addressed to it.
	API *API
	// BasePath is where the SDK's routes live. Default /api/auth.
	BasePath string
	// RedirectURI defaults to {origin}{BasePath}/callback; it must be
	// registered on the app verbatim.
	RedirectURI string
	// SignInPath is the app's own sign-in page. Set, a failed sign-in lands
	// there with ?error=; unset (an app that signs in on the hosted page), it
	// lands on the SDK's error page (BasePath + "/" + SignInErrorRoute). A
	// failed embedded sign-in, one that ran on the app's own page, lands here
	// either way. In browser mode, signed-out page loads land here too.
	// ProviderProps names it to the widgets in server mode. Default /login.
	SignInPath string
	// SignUpPath is the app's own sign-up page, which ProviderProps names to
	// the widgets in server mode beside SignInPath. Default /signup.
	SignUpPath string
	// AfterSignInPath is where a sign-in lands when it did not start from a
	// page. Default /.
	AfterSignInPath string
	// AfterSignOutPath is where a sign-out lands. The issuer sends the
	// browser back here, so it is registered on the app as a post-logout
	// redirect URI. Default /.
	AfterSignOutPath string
	// Prompt is an OIDC prompt to send, such as login.
	Prompt string
	// CookieName names the session cookie. Default pontive_session.
	CookieName string
	// SecureCookies sets the cookies' Secure flag. Default: whether the public
	// origin is https.
	SecureCookies *bool
	// IframeSafe writes the SDK's cookies SameSite=None; Secure, so a browser
	// still sends them to a page inside an app builder's preview iframe on
	// another site. ModeAuto (the default) does so on a builder preview host;
	// Lax everywhere else.
	IframeSafe Mode
	// PreviewCallback signs in through the auth domain's hosted preview
	// callback, in a popup, for an app builder's preview whose host changes per
	// draft and cannot be registered. ModeAuto (the default) does so on a known
	// builder's preview host.
	PreviewCallback Mode
	// SessionMaxAge is the session cookie's lifetime. Default 7 days.
	SessionMaxAge time.Duration
	// RefreshSkew refreshes when less than this remains on the access token.
	// Default 60 seconds.
	RefreshSkew time.Duration
	// HTTPClient calls the issuer. A client with a 10-second timeout when nil.
	// The frontend API route forwards through a copy of it that follows no
	// redirect and keeps no cookie jar.
	HTTPClient *http.Client
	// Logger receives failed sign-ins and refreshes. slog.Default() when nil.
	Logger *slog.Logger
	// ProxyHops is how many proxies stand in front of this server, each
	// appending to X-Forwarded-For the address it accepted the connection
	// from: 1 behind one load balancer, 2 behind a CDN and a load balancer.
	// With a ClientSecret, the frontend API route reads the user's address
	// there and vouches for it to the auth server, so its brute-force
	// protection, audit log and sessions see the user and not this server
	// (pontive-spec 52 §14.4). Default PONTIVE_PROXY_HOPS, else 1.
	ProxyHops int

	now func() time.Time
}

type mode int

const (
	modeServer mode = iota
	modeBrowser
)

type resolved struct {
	mode          mode
	issuer        string
	clientID      string
	clientSecret  string
	sessionSecret string
	baseURL       string
	authPath      string
	scopes        string
	resource      string
	basePath      string
	redirectURI   string
	signInPath    string
	// ownSignInPage is whether the app set SignInPath: its failed sign-ins
	// land there rather than on the SDK's error page.
	ownSignInPage   bool
	signUpPath      string
	afterSignInPath string
	afterSignOut    string
	prompt          string
	cookieName      string
	secureCookies   *bool
	iframeSafe      Mode
	previewCallback Mode
	sessionMaxAge   time.Duration
	refreshSkew     time.Duration
	client          *http.Client
	logger          *slog.Logger
	proxyHops       int
	now             func() time.Time
}

func env(value, name string) string {
	if strings.TrimSpace(value) != "" {
		return value
	}
	return strings.TrimSpace(os.Getenv(name))
}

func or[T comparable](v, fallback T) T {
	var zero T
	if v == zero {
		return fallback
	}
	return v
}

func resolve(c Config) (*resolved, error) {
	r := &resolved{
		issuer:          urlx.TrimSlash(env(c.Issuer, pontive.EnvIssuer)),
		clientID:        env(c.ClientID, pontive.EnvClientID),
		clientSecret:    env(c.ClientSecret, pontive.EnvClientSecret),
		sessionSecret:   env(c.SessionSecret, pontive.EnvSessionSecret),
		authPath:        urlx.TrimSlash(or(c.AuthPath, DefaultAuthPath)),
		scopes:          or(c.Scopes, DefaultScopes),
		basePath:        urlx.TrimSlash(or(c.BasePath, DefaultBasePath)),
		redirectURI:     c.RedirectURI,
		signInPath:      or(c.SignInPath, DefaultSignInPath),
		ownSignInPage:   c.SignInPath != "",
		signUpPath:      or(c.SignUpPath, DefaultSignUpPath),
		afterSignInPath: or(c.AfterSignInPath, DefaultAfterSignIn),
		afterSignOut:    or(c.AfterSignOutPath, DefaultAfterSignOut),
		prompt:          c.Prompt,
		cookieName:      or(c.CookieName, DefaultCookieName),
		secureCookies:   c.SecureCookies,
		iframeSafe:      or(c.IframeSafe, ModeAuto),
		previewCallback: or(c.PreviewCallback, ModeAuto),
		sessionMaxAge:   or(c.SessionMaxAge, DefaultSessionMaxAge),
		refreshSkew:     or(c.RefreshSkew, DefaultRefreshSkew),
		client:          c.HTTPClient,
		logger:          c.Logger,
		proxyHops:       c.ProxyHops,
		now:             c.now,
	}
	if r.proxyHops == 0 {
		if raw := env("", pontive.EnvProxyHops); raw != "" {
			hops, err := strconv.Atoi(raw)
			if err != nil {
				return nil, fmt.Errorf("%w: %q", ErrInvalidProxyHops, raw)
			}
			r.proxyHops = hops
		} else {
			r.proxyHops = DefaultProxyHops
		}
	}
	if r.proxyHops < 1 {
		return nil, fmt.Errorf("%w: %d", ErrInvalidProxyHops, r.proxyHops)
	}
	if c.API != nil {
		r.resource = strings.TrimSpace(c.API.Resource)
		if r.resource == "" {
			return nil, ErrMissingAPIResource
		}
		for _, scope := range c.API.Scopes {
			if scope == "" || strings.ContainsFunc(scope, unicode.IsSpace) {
				return nil, fmt.Errorf("%w: %q", ErrInvalidAPIScope, scope)
			}
		}
		r.scopes = withScopes(r.scopes, c.API.Scopes)
	}
	if r.clientSecret == "" {
		r.mode = modeBrowser
	}
	if r.issuer == "" {
		return nil, ErrMissingIssuer
	}
	if _, ok := urlx.ParseAbsolute(r.issuer); !ok {
		return nil, fmt.Errorf("serverauth: Issuer %q is not an absolute http(s) URL", r.issuer)
	}
	if r.clientID == "" {
		return nil, ErrMissingClientID
	}
	if r.mode == modeServer {
		if r.sessionSecret == "" {
			return nil, ErrMissingSessionSecret
		}
		if len(r.sessionSecret) < 32 {
			return nil, ErrSessionSecretTooShort
		}
	}
	if c.BaseURL != "" {
		u, ok := urlx.ParseAbsolute(c.BaseURL)
		if !ok {
			return nil, fmt.Errorf("%w: %q", ErrInvalidBaseURL, c.BaseURL)
		}
		r.baseURL = urlx.Origin(u)
	}
	for _, m := range []Mode{r.iframeSafe, r.previewCallback} {
		if m != ModeAuto && m != ModeAlways && m != ModeNever {
			return nil, fmt.Errorf("%w: %q", ErrInvalidMode, m)
		}
	}
	if r.client == nil {
		r.client = &http.Client{Timeout: 10 * time.Second}
	}
	if r.logger == nil {
		r.logger = slog.Default()
	}
	if r.now == nil {
		r.now = time.Now
	}
	return r, nil
}

// withScopes is scopes and then extra, each once, in that order.
func withScopes(scopes string, extra []string) string {
	all := append(strings.Fields(scopes), extra...)
	seen := make(map[string]bool, len(all))
	out := all[:0]
	for _, scope := range all {
		if !seen[scope] {
			seen[scope] = true
			out = append(out, scope)
		}
	}
	return strings.Join(out, " ")
}
