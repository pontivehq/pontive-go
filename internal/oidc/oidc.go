// Package oidc is the relying party's side of OpenID Connect against one
// issuer: discovery, the issuer's keys, PKCE, the token endpoint, pushed
// authorization requests, token revocation, userinfo and RP-initiated logout.
// Standard OIDC only, so any compliant issuer works.
package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/internal/flight"
	"github.com/pontivehq/pontive-go/internal/jwtverify"
)

const maxResponseBytes = 1 << 20

// Discovery is the part of the OIDC discovery document the SDK reads.
type Discovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
	EndSessionEndpoint    string `json:"end_session_endpoint"`
	// BackchannelAuthenticationEndpoint is CIBA's (/oauth2/bc-authorize).
	BackchannelAuthenticationEndpoint string `json:"backchannel_authentication_endpoint"`
	// PushedAuthorizationRequestEndpoint is RFC 9126's (/oauth2/par,
	// pontive-spec 52 §3).
	PushedAuthorizationRequestEndpoint string `json:"pushed_authorization_request_endpoint"`
	// RevocationEndpoint is RFC 7009's (/oauth2/revoke).
	RevocationEndpoint string `json:"revocation_endpoint"`
}

// TokenResponse is a token endpoint's success.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	Scope        string `json:"scope"`
}

// TokenEndpointError is a token endpoint's refusal, with its OAuth error code.
type TokenEndpointError struct {
	Status      int
	Code        string
	Description string
	// Body is the refusal's body as answered, for a profile whose errors
	// carry fields beside RFC 6749's (pontive-spec 62 §6.5).
	Body []byte
}

func (e *TokenEndpointError) Error() string {
	return fmt.Sprintf("token endpoint %d %s: %s", e.Status, e.Code, e.Description)
}

// PushedAuthorizationError is the pushed authorization request endpoint's
// refusal (RFC 9126 §2.3), with its OAuth error code.
type PushedAuthorizationError struct {
	Status      int
	Code        string
	Description string
}

func (e *PushedAuthorizationError) Error() string {
	return fmt.Sprintf("pushed authorization request %d %s: %s", e.Status, e.Code, e.Description)
}

// PushedAuthorizationUnsupportedError is an issuer whose discovery names no
// pushed_authorization_request_endpoint.
type PushedAuthorizationUnsupportedError struct {
	Issuer string
}

func (e *PushedAuthorizationUnsupportedError) Error() string {
	return "the issuer " + e.Issuer + " offers no pushed_authorization_request_endpoint in its discovery"
}

// Provider is one issuer. Its discovery document is fetched on first use and
// kept; a failure is not kept, so the next call retries.
type Provider struct {
	issuer string
	client *http.Client
	logger *slog.Logger

	mu        sync.Mutex
	discovery *Discovery
	discover  flight.Group[struct{}, *Discovery]

	keys *jwtverify.KeySet
}

// New returns the provider for issuer (trailing slashes dropped).
func New(issuer string, client *http.Client, logger *slog.Logger, now func() time.Time) *Provider {
	p := &Provider{issuer: strings.TrimRight(issuer, "/"), client: client, logger: logger}
	p.keys = jwtverify.NewKeySet(func(ctx context.Context) (string, error) {
		d, err := p.Discover(ctx)
		if err != nil {
			return "", err
		}
		return d.JWKSURI, nil
	}, client, logger, now)
	return p
}

// Issuer is the issuer this provider speaks to.
func (p *Provider) Issuer() string { return p.issuer }

// Keys is the issuer's key set.
func (p *Provider) Keys() *jwtverify.KeySet { return p.keys }

// Discover returns the issuer's discovery document.
func (p *Provider) Discover(ctx context.Context) (*Discovery, error) {
	p.mu.Lock()
	d := p.discovery
	p.mu.Unlock()
	if d != nil {
		return d, nil
	}
	return p.discover.Do(ctx, struct{}{}, func(ctx context.Context) (*Discovery, error) {
		var d Discovery
		if err := p.getJSON(ctx, p.issuer+"/.well-known/openid-configuration", "", &d); err != nil {
			return nil, fmt.Errorf("OIDC discovery failed for %s: %w", p.issuer, err)
		}
		if d.JWKSURI == "" || d.TokenEndpoint == "" || d.AuthorizationEndpoint == "" {
			return nil, fmt.Errorf("OIDC discovery for %s lacks an endpoint", p.issuer)
		}
		p.mu.Lock()
		p.discovery = &d
		p.mu.Unlock()
		return &d, nil
	})
}

func (p *Provider) getJSON(ctx context.Context, uri, bearer string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", pontive.UserAgent)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %d", uri, res.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(res.Body, maxResponseBytes)).Decode(out)
}

// AuthParams are an authorization request's variable parts.
type AuthParams struct {
	ClientID       string
	RedirectURI    string
	Scopes         string
	State          string
	Nonce          string
	CodeChallenge  string
	Prompt         string
	OrganizationID string
	LoginHint      string
	// Resource is the API the sign-in is for (RFC 8707), whose scopes are in
	// Scopes.
	Resource string
	// InviteToken is the invitation the sign-in accepts: the issuer carries it
	// to the sign-in page, whose flow accepts the invitation.
	InviteToken string
}

// authorizationParams are the authorization request's parameters, as
// AuthorizationURL sends them and PushAuthorizationRequest pushes them.
func authorizationParams(in AuthParams) url.Values {
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", in.ClientID)
	q.Set("redirect_uri", in.RedirectURI)
	q.Set("scope", in.Scopes)
	q.Set("state", in.State)
	q.Set("nonce", in.Nonce)
	q.Set("code_challenge", in.CodeChallenge)
	q.Set("code_challenge_method", "S256")
	if in.Prompt != "" {
		q.Set("prompt", in.Prompt)
	}
	if in.OrganizationID != "" {
		q.Set("organization_id", in.OrganizationID)
	}
	if in.LoginHint != "" {
		q.Set("login_hint", in.LoginHint)
	}
	if in.Resource != "" {
		q.Set("resource", in.Resource)
	}
	if in.InviteToken != "" {
		q.Set("invite_token", in.InviteToken)
	}
	return q
}

// AuthorizationURL is the authorization request (code flow, PKCE S256).
func (p *Provider) AuthorizationURL(ctx context.Context, in AuthParams) (string, error) {
	d, err := p.Discover(ctx)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(d.AuthorizationEndpoint)
	if err != nil {
		return "", err
	}
	q := u.Query()
	for k, v := range authorizationParams(in) {
		q[k] = v
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// PushedRequest is the pushed authorization request endpoint's answer: the
// request_uri a flow starts with, single use and short-lived.
type PushedRequest struct {
	RequestURI string
	// ExpiresIn is the request_uri's lifetime in seconds, 0 when not given.
	ExpiresIn int64
}

// PushAuthorizationRequest pushes an authorization request (RFC 9126;
// pontive-spec 52 §3): the parameters AuthorizationURL sends, plus
// auth_base_url when set, posted to the issuer's
// pushed_authorization_request_endpoint with the client's credentials.
// authBaseURL is where the app's server forwards the frontend API, where the
// flow's emailed links land.
//
// A *PushedAuthorizationUnsupportedError when the issuer's discovery names no
// such endpoint, and a *PushedAuthorizationError when it refuses.
func (p *Provider) PushAuthorizationRequest(ctx context.Context, clientSecret string, in AuthParams, authBaseURL string) (*PushedRequest, error) {
	d, err := p.Discover(ctx)
	if err != nil {
		return nil, err
	}
	if d.PushedAuthorizationRequestEndpoint == "" {
		return nil, &PushedAuthorizationUnsupportedError{Issuer: p.issuer}
	}
	form := authorizationParams(in)
	if authBaseURL != "" {
		form.Set("auth_base_url", authBaseURL)
	}
	status, body, err := p.send(ctx, d.PushedAuthorizationRequestEndpoint, in.ClientID, clientSecret, form)
	if err != nil {
		return nil, err
	}
	if status < 200 || status > 299 {
		code, description := oauthError(body)
		return nil, &PushedAuthorizationError{Status: status, Code: code, Description: description}
	}
	var answer struct {
		RequestURI any `json:"request_uri"`
		ExpiresIn  any `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		return nil, fmt.Errorf("%s answered something other than JSON: %w", d.PushedAuthorizationRequestEndpoint, err)
	}
	uri, _ := answer.RequestURI.(string)
	if uri == "" {
		return nil, &PushedAuthorizationError{Status: status, Code: "invalid_response", Description: "the answer carried no request_uri"}
	}
	expiresIn, _ := answer.ExpiresIn.(float64)
	return &PushedRequest{RequestURI: uri, ExpiresIn: int64(expiresIn)}, nil
}

// RevokeToken revokes a token (RFC 7009) with the client's credentials and
// returns the endpoint's status, or 0 when the issuer's discovery names no
// revocation_endpoint. RFC 7009 answers 200 for any token, so the status only
// tells that the request was taken. A confidential app revoking its own
// refresh token this way also ends the session it signed in embedded
// (pontive-spec 52 §7).
func (p *Provider) RevokeToken(ctx context.Context, clientID, clientSecret, token, tokenTypeHint string) (int, error) {
	d, err := p.Discover(ctx)
	if err != nil {
		return 0, err
	}
	if d.RevocationEndpoint == "" {
		return 0, nil
	}
	form := url.Values{}
	form.Set("token", token)
	form.Set("token_type_hint", tokenTypeHint)
	status, _, err := p.send(ctx, d.RevocationEndpoint, clientID, clientSecret, form)
	return status, err
}

// Token calls the token endpoint. A confidential client authenticates with
// HTTP Basic (RFC 6749 §2.3.1); client_id is always in the form too, which a
// public client needs and a confidential one is allowed.
func (p *Provider) Token(ctx context.Context, clientID, clientSecret string, form url.Values) (*TokenResponse, error) {
	d, err := p.Discover(ctx)
	if err != nil {
		return nil, err
	}
	var tr TokenResponse
	if err := p.PostForm(ctx, d.TokenEndpoint, clientID, clientSecret, form, &tr); err != nil {
		return nil, err
	}
	if tr.AccessToken == "" {
		return nil, errors.New("token endpoint answered without an access_token")
	}
	return &tr, nil
}

// PostForm POSTs an OAuth form to one of the issuer's endpoints, as Token
// does, and decodes a 2xx JSON answer into out (nil ignores the body). A
// refusal is a *TokenEndpointError with its OAuth error code.
func (p *Provider) PostForm(ctx context.Context, uri, clientID, clientSecret string, form url.Values, out any) error {
	status, body, err := p.send(ctx, uri, clientID, clientSecret, form)
	if err != nil {
		return err
	}
	if status < 200 || status > 299 {
		code, description := oauthError(body)
		return &TokenEndpointError{Status: status, Code: code, Description: description, Body: body}
	}
	if out == nil || len(strings.TrimSpace(string(body))) == 0 {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("%s answered something other than JSON: %w", uri, err)
	}
	return nil
}

// send POSTs an OAuth form with the client's authentication: HTTP Basic for
// a confidential client (RFC 6749 §2.3.1), each part form-encoded first, and
// client_id in the form, which a public client needs and a confidential one
// is allowed. It returns the status and the body, whatever the status.
func (p *Provider) send(ctx context.Context, uri, clientID, clientSecret string, form url.Values) (int, []byte, error) {
	form.Set("client_id", clientID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uri, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", pontive.UserAgent)
	if clientSecret != "" {
		req.Header.Set("Authorization", BasicCredentials(clientID, clientSecret))
	}
	res, err := p.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes))
	if err != nil {
		return 0, nil, err
	}
	return res.StatusCode, body, nil
}

// BasicCredentials is an HTTP Basic Authorization value for a client: its id
// and secret, each form-encoded first (RFC 6749 §2.3.1), as the token calls
// send them.
func BasicCredentials(clientID, clientSecret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(clientID)+":"+url.QueryEscape(clientSecret)))
}

// oauthError is a refusal's OAuth error code and description (RFC 6749 §5.2),
// or unknown_error when its body carries none.
func oauthError(body []byte) (code, description string) {
	code = "unknown_error"
	var oauth struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if json.Unmarshal(body, &oauth) == nil {
		if oauth.Error != "" {
			code = oauth.Error
		}
		description = oauth.ErrorDescription
	}
	return code, description
}

// UserInfo returns the user's profile claims (OIDC Core §5.3), or nil when the
// issuer offers no userinfo endpoint.
func (p *Provider) UserInfo(ctx context.Context, accessToken string) (map[string]any, error) {
	d, err := p.Discover(ctx)
	if err != nil {
		return nil, err
	}
	if d.UserinfoEndpoint == "" {
		return nil, nil
	}
	var out map[string]any
	if err := p.getJSON(ctx, d.UserinfoEndpoint, accessToken, &out); err != nil {
		return nil, fmt.Errorf("userinfo: %w", err)
	}
	return out, nil
}

// EndSessionURL is the RP-initiated logout URL, or "" when the issuer offers
// none. logout_hint carries the sid, which is what lets the issuer end its
// session without asking "Sign out?".
func (p *Provider) EndSessionURL(ctx context.Context, clientID, postLogoutRedirectURI, sessionID string) (string, error) {
	d, err := p.Discover(ctx)
	if err != nil {
		return "", err
	}
	if d.EndSessionEndpoint == "" {
		return "", nil
	}
	u, err := url.Parse(d.EndSessionEndpoint)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("client_id", clientID)
	q.Set("post_logout_redirect_uri", postLogoutRedirectURI)
	if sessionID != "" {
		q.Set("logout_hint", sessionID)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// VerifyJWT verifies a JWT the issuer signed for audience, or any of also:
// signature, issuer (the discovered one), audience, exp and nbf.
func (p *Provider) VerifyJWT(
	ctx context.Context, raw, audience string, leeway time.Duration, now time.Time, also ...string,
) (map[string]any, error) {
	d, err := p.Discover(ctx)
	if err != nil {
		return nil, err
	}
	parsed, err := jwtverify.Parse(raw)
	if err != nil {
		return nil, err
	}
	return jwtverify.Verify(ctx, parsed, p.keys, jwtverify.Expect{
		Issuer:        d.Issuer,
		Audience:      audience,
		AlsoAudiences: also,
		Leeway:        leeway,
	}, now)
}

// RandomValue is a random, URL-safe value for state, nonce and the PKCE
// verifier: 32 bytes from crypto/rand.
func RandomValue() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// PKCEChallenge is the S256 challenge for verifier.
func PKCEChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// SHA256Hex keys state by a secret without holding the secret.
func SHA256Hex(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
