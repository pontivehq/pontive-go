package serverauth

import (
	"context"
	"net/url"
	"strings"
	"time"

	"github.com/pontivehq/pontive-go/internal/jwtverify"
)

// User is who is signed in.
type User struct {
	ID            string
	Email         string
	Name          string
	Username      string
	Picture       string
	EmailVerified bool
}

// Organization is the organization a session acts in, as its access token
// states it. Roles and permissions are the user's effective ones there, which
// the auth server resolves afresh on every refresh. There is no single role: a
// member can hold several, with no precedence, so check for the one you need.
type Organization struct {
	ID          string
	Roles       []string
	Permissions []string
}

// Session is what the app gets.
type Session struct {
	User User
	// AccessToken is a valid access token, for calling APIs as this user.
	// Addressed to the API the app signs in for (Config.API), which accepts
	// it as Authorization: Bearer; without one, to the app itself.
	AccessToken string
	// ExpiresAt is when the access token expires.
	ExpiresAt time.Time
	// SessionID is the issuer's session id (sid), when it sent one.
	SessionID string
	// Organization is the organization the session acts in, or nil: a B2B
	// session whose app has not picked an organization, or whose user belongs
	// to none. A B2C session is always in the user's own organization, nil
	// only while it is suspended. Move it with the switch-organization route
	// (Auth.SwitchOrganizationPath).
	Organization *Organization
	// Claims are every claim of the access token: the claims template's beside
	// the standard ones the fields above are read from. A claim is whatever the
	// issuer wrote, so check its type before using it.
	Claims map[string]any
}

// RefreshOutcome is what a refresh produced, for middleware to apply.
type RefreshOutcome struct {
	// Session after the refresh, or nil when there is none (or it could not be
	// refreshed).
	Session *Session
	// SetCookies are Set-Cookie values for the response; empty when nothing
	// changed.
	SetCookies []string
	// CookieHeader is the request's Cookie header as whatever handles this
	// request next should see it, carrying the refreshed session.
	CookieHeader string
	// Handshake is set, in browser mode only, when a signed-in browser's access
	// token has lapsed: a path on this app's origin to send a page navigation
	// to. Any other request proceeds without a session.
	Handshake string
}

// SwitchOrganizationRoute is the route, under BasePath, that moves a session to
// another organization.
const SwitchOrganizationRoute = "switch-organization"

// OrganizationErrorParam is why a switch did not happen, on the return path:
// not_a_member when the user cannot act in that organization, invalid_request
// without an organization_id, switch_failed otherwise.
const OrganizationErrorParam = "organization_error"

func organizationFromClaims(claims map[string]any) *Organization {
	id, _ := claims["org_id"].(string)
	if id == "" {
		return nil
	}
	return &Organization{ID: id, Roles: stringList(claims["roles"]), Permissions: stringList(claims["permissions"])}
}

// claimsFromToken reads an access token's claims without verifying them, or
// none when it is not a JWT. Only ever called on a token that came straight
// from the token endpoint over TLS, or one already verified.
func claimsFromToken(token string) map[string]any {
	p, err := jwtverify.Parse(token)
	if err != nil {
		return map[string]any{}
	}
	return p.Payload
}

func stringList(v any) []string {
	arr, _ := v.([]any)
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func userFrom(claims map[string]any) User {
	str := func(k string) string { s, _ := claims[k].(string); return s }
	name := str("name")
	if name == "" {
		name = strings.TrimSpace(strings.Join(nonEmpty(str("given_name"), str("family_name")), " "))
	}
	if name == "" {
		name = str("email")
	}
	verified, _ := claims["email_verified"].(bool)
	return User{
		ID:            str("sub"),
		Email:         str("email"),
		Name:          name,
		Username:      str("preferred_username"),
		Picture:       str("picture"),
		EmailVerified: verified,
	}
}

func nonEmpty(values ...string) []string {
	var out []string
	for _, v := range values {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

type sessionKey struct{}

func withSession(ctx context.Context, s *Session) context.Context {
	return context.WithValue(ctx, sessionKey{}, s)
}

// SessionFrom returns the session Middleware put in the request's context, or
// nil when there is none.
func SessionFrom(ctx context.Context) *Session {
	s, _ := ctx.Value(sessionKey{}).(*Session)
	return s
}

// safePath is value when it is a same-origin path, else fallback: no open
// redirect.
func safePath(value, fallback string) string {
	if strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "//") && !strings.HasPrefix(value, "/\\") {
		return value
	}
	return fallback
}

// SwitchOrganizationPath is the path a browser is sent to, on this app, to
// switch the session to organizationID and then land on returnTo.
func switchOrganizationPath(basePath, organizationID, returnTo string) string {
	if returnTo == "" {
		returnTo = "/"
	}
	q := url.Values{}
	q.Set("organization_id", organizationID)
	q.Set("returnTo", returnTo)
	return basePath + "/" + SwitchOrganizationRoute + "?" + q.Encode()
}
