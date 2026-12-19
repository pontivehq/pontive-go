package serverauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/pontivehq/pontive-go/internal/oidc"
)

// TokenEndpointError is the token endpoint's refusal, with its OAuth error code.
type TokenEndpointError = oidc.TokenEndpointError

// Auth is server-side sessions for one app. Safe for concurrent use; create one
// per app and share it.
type Auth struct {
	cfg  *resolved
	core core
}

type core interface {
	// route is the handler for one of the SDK's routes, or nil.
	route(r *http.Request) http.HandlerFunc
	session(ctx context.Context, cookieHeader string) *Session
	refresh(r *http.Request) (RefreshOutcome, error)
}

// New returns the sessions for cfg, with every empty Issuer, ClientID,
// ClientSecret and SessionSecret taken from its PONTIVE_* variable.
func New(cfg Config) (*Auth, error) {
	r, err := resolve(cfg)
	if err != nil {
		return nil, err
	}
	a := &Auth{cfg: r}
	if r.mode == modeServer {
		a.core = newServerMode(r)
	} else {
		a.core = newBrowserMode(r)
	}
	return a, nil
}

// Handler serves the SDK's routes under BasePath and answers 404 for anything
// else. With a ClientSecret: login, callback, logout, switch-organization and
// the widgets' frontend API, v1/frontend/…, forwarded to the issuer with each
// flow's start bound to an authorization request the server pushes
// (pontive-spec 52). Without one: switch-organization; the browser SDK signs
// in and out.
//
// Middleware serves the same routes itself, so mount Handler only when the
// routes should live apart from the middleware.
func (a *Auth) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := a.core.route(r); h != nil {
			h(w, r)
			return
		}
		http.NotFound(w, r)
	})
}

// Middleware serves the SDK's routes, and for every other request refreshes
// the session ahead of next: the refreshed cookies go on the response, the
// refreshed Cookie header on the request next sees, and the session (or nil)
// in its context, for SessionFrom. Concurrent requests for one session share
// one refresh.
//
// In browser mode, a page navigation whose access token has lapsed while the
// user is still signed in is sent through the auth server's session handshake
// and comes straight back; other requests proceed without a session.
func (a *Auth) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := a.core.route(r); h != nil {
			h(w, r)
			return
		}
		out, err := a.core.refresh(r)
		if err != nil {
			a.cfg.logger.Error("[pontive] could not write the session", "error", err)
		}
		for _, c := range out.SetCookies {
			w.Header().Add("Set-Cookie", c)
		}
		if out.Handshake != "" && isPageNavigation(r) {
			redirect(w, out.Handshake)
			return
		}
		r2 := r.WithContext(withSession(r.Context(), out.Session))
		if out.CookieHeader != r.Header.Get("Cookie") {
			r2.Header = r.Header.Clone()
			if out.CookieHeader == "" {
				r2.Header.Del("Cookie")
			} else {
				r2.Header.Set("Cookie", out.CookieHeader)
			}
		}
		next.ServeHTTP(w, r2)
	})
}

// RequireSession lets a request with a session through to next. Without one,
// a page navigation is sent to sign in (BasePath/login, returning to the page;
// in browser mode, SignInPath) and anything else is answered 401. Run it
// inside Middleware, whose session it reads; outside, it reads the cookie.
func (a *Auth) RequireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, ran := r.Context().Value(sessionKey{}).(*Session)
		if !ran {
			s = a.GetSession(r)
		}
		if s != nil {
			next.ServeHTTP(w, r)
			return
		}
		if isPageNavigation(r) {
			returnTo := r.URL.Path
			if r.URL.RawQuery != "" {
				returnTo += "?" + r.URL.RawQuery
			}
			redirect(w, a.signInPath(returnTo))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthenticated", "message": "Sign in to continue."})
	})
}

// GetSession is the request's session, or nil. Read-only and never refreshes,
// so any code can call it. It returns nil for a session whose access token has
// expired: Middleware, run ahead of the request, is what keeps it current.
// Inside Middleware, SessionFrom(r.Context()) is the same session, already read.
func (a *Auth) GetSession(r *http.Request) *Session {
	return a.core.session(r.Context(), r.Header.Get("Cookie"))
}

// Refresh refreshes the session when its access token is about to expire, for
// a framework whose middleware Middleware does not fit. Apply the outcome:
// SetCookies on the response, CookieHeader on the request handled next, and
// Handshake (browser mode) for a page navigation.
func (a *Auth) Refresh(r *http.Request) (RefreshOutcome, error) {
	return a.core.refresh(r)
}

// LoginPath is the path that starts a sign-in and then lands on returnTo, a
// same-origin path.
func (a *Auth) LoginPath(returnTo string) string {
	q := url.Values{}
	if returnTo != "" {
		q.Set("returnTo", returnTo)
	}
	p := a.cfg.basePath + "/login"
	if len(q) > 0 {
		p += "?" + q.Encode()
	}
	return p
}

// LogoutPath is the path that signs out.
func (a *Auth) LogoutPath() string { return a.cfg.basePath + "/logout" }

// ProviderProps are the inputs of the page's <pont-provider> (the browser
// SDK's provider) that the server knows. Render the provider with them from
// server code; the JSON names are @pontive/server's providerProps().
type ProviderProps struct {
	// AppID is the app's id (app-id).
	AppID string `json:"appId"`
	// Domain is where the widgets reach the frontend API on this origin: the
	// SDK's BasePath with a ClientSecret, which forwards it, else the auth
	// proxy's AuthPath.
	Domain string `json:"domain"`
	// Mode is "server" with a ClientSecret: the server holds the session, and
	// each flow the widgets start is bound to an authorization request it
	// pushes and ends in a code for its callback (pontive-spec 52). Empty in
	// browser mode.
	Mode string `json:"mode,omitempty"`
	// SignInURL and SignUpURL are the app's sign-in and sign-up pages,
	// SignInPath and SignUpPath, in server mode (signin-url, signup-url).
	SignInURL string `json:"signinUrl,omitempty"`
	SignUpURL string `json:"signupUrl,omitempty"`
	// Issuer is the auth domain, in server mode, where Domain is the SDK's
	// route.
	Issuer string `json:"issuer,omitempty"`
	// Scope is the scopes the SDK signs in with, in server mode.
	Scope string `json:"scope,omitempty"`
}

// ProviderProps are the page's <pont-provider> inputs. With a ClientSecret
// they put the widgets in server mode: rendering the sign-in widget on the
// app's own page is embedded sign-in, with nothing else to configure.
func (a *Auth) ProviderProps() ProviderProps {
	if a.cfg.mode == modeBrowser {
		return ProviderProps{AppID: a.cfg.clientID, Domain: a.cfg.authPath}
	}
	return ProviderProps{
		AppID:     a.cfg.clientID,
		Domain:    a.cfg.basePath,
		Mode:      "server",
		SignInURL: a.cfg.signInPath,
		SignUpURL: a.cfg.signUpPath,
		Issuer:    a.cfg.issuer,
		Scope:     a.cfg.scopes,
	}
}

// SwitchOrganizationPath is the path a browser is sent to, on this app, to
// move the session to organizationID and then land on returnTo ("/" when
// empty). Link to it, or redirect to it.
func (a *Auth) SwitchOrganizationPath(organizationID, returnTo string) string {
	return switchOrganizationPath(a.cfg.basePath, organizationID, returnTo)
}

func (a *Auth) signInPath(returnTo string) string {
	if a.cfg.mode == modeBrowser {
		return a.cfg.signInPath
	}
	return a.LoginPath(returnTo)
}

// isPageNavigation is whether a request is the browser loading a page, the
// one kind of request a redirect can serve. A fetch or a form post would get
// a redirect chain instead of what it asked for.
func isPageNavigation(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" {
		return mode == "navigate"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}
