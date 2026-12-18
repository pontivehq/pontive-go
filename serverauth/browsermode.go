package serverauth

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/pontivehq/pontive-go/internal/jwtverify"
	"github.com/pontivehq/pontive-go/internal/oidc"
)

// Browser mode: server-side sessions for an app whose browser holds the
// session, a regular app or a public oauth app on the browser SDK.
//
// The browser SDK signs the user in and is the only thing that ever spends the
// refresh token. The auth server, reached through the auth proxy on this app's
// origin, keeps an HttpOnly cookie holding the current access token. The
// server reads and verifies that cookie, and nothing more, so there is exactly
// one refresher per session and rotation never sees a token spent twice.
//
// When a page navigation arrives with no live access token but with the
// session marker, the access token has lapsed while the user is still signed
// in. The browser is sent through the auth server's session handshake, which
// renews the cookies and brings it straight back.

const (
	// AccessCookie holds the access token, written by the auth server through
	// the auth proxy.
	AccessCookie = "__Host-pontive_access"
	// SessionHintCookie is the readable marker: the browser holds a refresh token.
	SessionHintCookie = "__Secure-pontive_session_state"
)

type browserMode struct {
	cfg      *resolved
	provider *oidc.Provider

	// Profiles by access token, until the token expires. An access token
	// carries who the user is (sub) but not their email or name, so the
	// profile comes from userinfo, once per token per process. Keyed by a hash
	// so the map never holds a live credential.
	mu       sync.Mutex
	profiles map[string]profileEntry
}

type profileEntry struct {
	expiresAt time.Time
	profile   map[string]any
}

func newBrowserMode(cfg *resolved) *browserMode {
	return &browserMode{cfg: cfg, provider: oidc.New(cfg.issuer, cfg.client, cfg.logger, cfg.now), profiles: map[string]profileEntry{}}
}

func (b *browserMode) profileFor(ctx context.Context, token string, expiresAt time.Time) map[string]any {
	now := b.cfg.now()
	key := oidc.SHA256Hex(token)
	b.mu.Lock()
	for k, e := range b.profiles {
		if !e.expiresAt.After(now) {
			delete(b.profiles, k)
		}
	}
	entry, ok := b.profiles[key]
	b.mu.Unlock()
	if ok {
		return entry.profile
	}

	profile, err := b.provider.UserInfo(ctx, token)
	if err != nil {
		// The session is valid without a profile: fall back to what the token
		// says, and let the next request try again.
		b.cfg.logger.Warn("[pontive] could not read the user's profile", "error", err)
		return nil
	}
	b.mu.Lock()
	b.profiles[key] = profileEntry{expiresAt: expiresAt, profile: profile}
	b.mu.Unlock()
	return profile
}

func (b *browserMode) session(ctx context.Context, cookieHeader string) *Session {
	token, ok := parseCookies(cookieHeader).get(AccessCookie)
	if !ok || token == "" {
		return nil
	}
	// Addressed to the app, or to its API when it signs in for one.
	var also []string
	if b.cfg.resource != "" {
		also = []string{b.cfg.resource}
	}
	claims, err := b.provider.VerifyJWT(ctx, token, b.cfg.clientID, 0, b.cfg.now(), also...)
	if err != nil {
		// An expired token is the ordinary case, which the handshake renews,
		// and not worth a warning. Anything else is.
		if !errors.Is(err, jwtverify.ErrExpired) {
			b.cfg.logger.Warn("[pontive] access token cookie refused", "error", err)
		}
		return nil
	}
	expiresAt, _ := jwtverify.NumericDate(claims["exp"])
	profile := b.profileFor(ctx, token, expiresAt)

	// The token's own claims win for sub: the profile describes the user the
	// token names, never another one.
	merged := map[string]any{}
	for k, v := range profile {
		merged[k] = v
	}
	for k, v := range claims {
		merged[k] = v
	}
	sid, _ := claims["sid"].(string)
	return &Session{
		User:         userFrom(merged),
		AccessToken:  token,
		ExpiresAt:    expiresAt,
		SessionID:    sid,
		Organization: organizationFromClaims(claims),
		Claims:       claims,
	}
}

// handshakePath is the auth server's session handshake, on this app's origin
// through the auth proxy, as a path.
func (b *browserMode) handshakePath(returnTo, organizationID string) string {
	q := url.Values{}
	q.Set("client_id", b.cfg.clientID)
	q.Set("return_to", returnTo)
	if organizationID != "" {
		q.Set("organization_id", organizationID)
	}
	return b.cfg.authPath + "/oauth2/session?" + q.Encode()
}

// route: sign-in and sign-out belong to the browser SDK in this mode.
// Switching organization is the one route: the browser is sent through the
// auth server's session handshake with the organization, which renews its
// cookies into it, so the browser stays the only thing that spends the
// refresh token. A refused switch comes back with organization_error.
func (b *browserMode) route(r *http.Request) http.HandlerFunc {
	if r.URL.Path != b.cfg.basePath+"/"+SwitchOrganizationRoute {
		return nil
	}
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		returnTo := safePath(q.Get("returnTo"), "/")
		organizationID := q.Get("organization_id")
		// Same-origin paths, never absolute URLs built from the request:
		// behind a proxy that is the server's own address, not the host the
		// browser used. The browser resolves a relative Location itself.
		if organizationID == "" {
			redirect(w, returnTo)
			return
		}
		redirect(w, b.handshakePath(returnTo, organizationID))
	}
}

func (b *browserMode) refresh(r *http.Request) (RefreshOutcome, error) {
	header := r.Header.Get("Cookie")
	session := b.session(r.Context(), header)
	outcome := RefreshOutcome{Session: session, CookieHeader: header}
	if session != nil {
		return outcome, nil
	}
	if _, signedIn := parseCookies(header).get(SessionHintCookie); !signedIn {
		return outcome, nil
	}
	// Signed in, but the access token has lapsed. Never refreshed here: the
	// browser goes through the handshake, so the browser stays the only thing
	// that spends the refresh token.
	returnTo := r.URL.Path
	if r.URL.RawQuery != "" {
		returnTo += "?" + r.URL.RawQuery
	}
	outcome.Handshake = b.handshakePath(returnTo, "")
	return outcome, nil
}
