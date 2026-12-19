// Package providertoken gets a user's provider token, their access token at
// Google, Slack or another provider their connected account holds, for an
// agent acting for them or a registered API's backend acting for its
// caller's user (pontive-spec 62): a token exchange (RFC 8693) at the
// instance auth domain's token endpoint.
//
// One client serves both callers; its credential decides which it is:
//
//   - An agent (agt_…) proves a live delegation from the user with its own
//     delegated token, the user's access token, or the delegation grant's id
//     (dlg_…), and is released a token within the admin's ceiling for it on
//     the connection and the user's grant.
//   - A registered API's backend service account (sa_…) exchanges the
//     user's access token its API received, within its ceiling.
//
// When the user must act first, Get returns an *InteractionRequiredError
// carrying a link: to the hosted /connect page when the user has not
// connected the account, must connect it again or has not granted a scope
// the call needs, or to /approve when a person must approve the release.
// Send the user there and call Get again. A denied or expired approval is an
// *OAuthError matching approval.ErrDenied or approval.ErrExpired.
//
//	tokens, err := providertoken.New(providertoken.Config{
//		Issuer:       "https://acme.auth.us.pontive.app",
//		ClientID:     "agt_…",
//		ClientSecret: os.Getenv("AGENT_CLIENT_SECRET"),
//	})
//	token, err := tokens.Get(ctx, providertoken.Request{
//		SubjectToken: delegatedToken, // or DelegationID: "dlg_…"
//		AppID:        "app_…",
//		Connection:   "google",
//		Scopes:       []string{"https://www.googleapis.com/auth/calendar.readonly"},
//		Purpose:      "Read Ann's calendar to prepare tomorrow's meeting",
//	})
//	var ie *providertoken.InteractionRequiredError
//	if errors.As(err, &ie) {
//		// send the user to ie.InteractionURI, then call Get again
//	}
//
// A released token is kept in the client's memory, never persisted, until 60
// seconds before it expires and at most 5 minutes, so a revoked delegation
// or a disconnect is seen within that; a token with no expiry is kept 5
// minutes. Each release is an audit entry and a quarter of an M2M token, so
// keep one client per credential. Concurrent Gets for one key share one
// request. The token itself is never logged, and no error carries it.
//
// In an MCP server on the official MCP Go SDK, mcpsdk.ToolScopes catches an
// *InteractionRequiredError a tool returns: it asks a client that declared
// URL-mode elicitation to open the link and runs the tool once more, and
// otherwise answers the tool error ToolResultText words.
//
// The token cannot be recalled once released: revoking the delegation stops
// the next release, not a token already handed over, which works at the
// provider until it expires.
package providertoken

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pontivehq/pontive-go/approval"
	"github.com/pontivehq/pontive-go/internal/flight"
	"github.com/pontivehq/pontive-go/internal/oidc"
	"github.com/pontivehq/pontive-go/internal/urlx"
)

const (
	// TokenType is the requested_token_type that picks the provider-token
	// profile, and the answer's issued_token_type.
	TokenType = "urn:pontive:params:oauth:token-type:provider-access-token"
	// GrantTypeTokenExchange is RFC 8693's grant.
	GrantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	// SubjectTokenTypeAccessToken is the subject type of an access token: the
	// agent's own delegated token, or the user's.
	SubjectTokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"
	// SubjectTokenTypeDelegationGrant is the subject type of a delegation
	// grant's id (dlg_…).
	SubjectTokenTypeDelegationGrant = "urn:pontive:params:oauth:token-type:delegation-grant"
	// ClientAssertionTypeJWT is the client_assertion_type of private_key_jwt
	// and of a federated assertion.
	ClientAssertionTypeJWT = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

// The reasons an *InteractionRequiredError gives (pontive-spec 62 §7.1).
const (
	// ReasonAccountNotConnected: the user has no account on the connection.
	ReasonAccountNotConnected = "account_not_connected"
	// ReasonReconnectRequired: the provider refused to refresh the token; the
	// user must connect the account again.
	ReasonReconnectRequired = "reconnect_required"
	// ReasonInsufficientGrantedScopes: a scope the call named is not granted;
	// MissingScopes lists them.
	ReasonInsufficientGrantedScopes = "insufficient_granted_scopes"
	// ReasonApprovalRequired: a person must approve the release;
	// ApprovalRequestID names the request.
	ReasonApprovalRequired = "approval_required"
)

const (
	// maxAge bounds how long a release is kept, whatever its expiry.
	maxAge = 5 * time.Minute
	// expirySkew is how long before its expiry a release stops being kept.
	expirySkew = 60 * time.Second
	// maxEntries bounds the cache.
	maxEntries     = 1000
	defaultTimeout = 10 * time.Second
)

// ErrInvalidConfig is wrapped by every configuration error New returns.
var ErrInvalidConfig = errors.New("providertoken: invalid configuration")

// ErrInvalidRequest is wrapped by the error Get returns, before asking
// anything, for a Request it cannot send.
var ErrInvalidRequest = errors.New("providertoken: invalid request")

// Config is a client's credential. Issuer and ClientID are required, with
// one of ClientSecret and ClientAssertion.
type Config struct {
	// Issuer is the instance's issuer, its auth domain.
	Issuer string
	// ClientID is an agent's id (agt_…) or a registered API's backend
	// service account's (sa_…).
	ClientID string
	// ClientSecret is the client's secret, sent with HTTP Basic.
	ClientSecret string
	// ClientAssertion returns a client_assertion per call instead of a
	// secret: a private_key_jwt the client signs (iss and sub its id, aud the
	// issuer, a fresh jti) or a token a trusted issuer signed for it
	// (federation). Called for every request, since assertions are single use.
	ClientAssertion func(ctx context.Context) (string, error)
	// HTTPClient calls the issuer. A client with a 10-second timeout when nil.
	HTTPClient *http.Client
	// Logger is slog.Default() when nil.
	Logger *slog.Logger
}

// Request names the user, through a proof, and the connection.
type Request struct {
	// SubjectToken is an access token: for an agent its own delegated token
	// or the user's token, for an API's backend the user's token its API
	// received. Set it or DelegationID.
	SubjectToken string
	// DelegationID is a delegation grant's id (dlg_…), for an agent.
	DelegationID string
	// AppID is the app whose connection it is (app_…). Required.
	AppID string
	// Connection is the connection's slug, such as google. Required.
	Connection string
	// Scopes are the provider scopes this call needs. Each must be allowed
	// and granted on the account; none asks for no minimum.
	Scopes []string
	// Purpose is why this release, 1 to 200 characters of plain text:
	// recorded in the audit, and the approval's summary when a rule gates
	// the release. Optional.
	Purpose string
	// AgentInstance names the agent's running instance, for an agent.
	AgentInstance string
}

// Token is a released provider token. It carries every scope the user
// granted, which may be more than the call asked for, and has no refresh
// token. Its String, GoString and LogValue never show AccessToken.
type Token struct {
	// AccessToken is the token for the provider's API.
	AccessToken string
	// ExpiresAt is when the provider expires it; zero when it set no expiry.
	ExpiresAt time.Time
	// Scopes are the scopes the token carries.
	Scopes []string
	// ConnectedAccountID is the connected account's id (cac_…).
	ConnectedAccountID string
}

func (t Token) describe() string {
	expires := "never"
	if !t.ExpiresAt.IsZero() {
		expires = t.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return fmt.Sprintf("providertoken.Token{ConnectedAccountID: %q, Scopes: %q, ExpiresAt: %s, AccessToken: [redacted]}", t.ConnectedAccountID, t.Scopes, expires)
}

// String describes the token without its value.
func (t Token) String() string { return t.describe() }

// GoString describes the token without its value, for %#v.
func (t Token) GoString() string { return t.describe() }

// LogValue logs the token without its value.
func (t Token) LogValue() slog.Value {
	attrs := []slog.Attr{
		slog.String("connected_account_id", t.ConnectedAccountID),
		slog.Any("scopes", t.Scopes),
		slog.String("access_token", "[redacted]"),
	}
	if !t.ExpiresAt.IsZero() {
		attrs = append(attrs, slog.Time("expires_at", t.ExpiresAt))
	}
	return slog.GroupValue(attrs...)
}

func (t *Token) clone() *Token {
	c := *t
	c.Scopes = slices.Clone(t.Scopes)
	return &c
}

// InteractionRequiredError is a release the user must act on first
// (interaction_required, pontive-spec 62 §7.1): send them to InteractionURI,
// then call Get again. errors.Is matches approval.ErrRequired for
// ReasonApprovalRequired.
type InteractionRequiredError struct {
	// Status is the HTTP status answered, 400.
	Status int
	// Reason is one of the Reason constants, or one added later.
	Reason string
	// InteractionURI is the hosted /connect page, or the approval request's
	// /approve page. Empty when no link can serve: a connection that declares
	// no connect scopes is connected by signing in to the app with it.
	InteractionURI string
	// MissingScopes are the scopes the call named that the user has not
	// granted, for ReasonInsufficientGrantedScopes.
	MissingScopes []string
	// ApprovalRequestID is the approval request (apr_…), for
	// ReasonApprovalRequired.
	ApprovalRequestID string
	// AppID and Connection are the Request's.
	AppID      string
	Connection string
}

func (e *InteractionRequiredError) Error() string {
	msg := fmt.Sprintf("providertoken: interaction_required (%s) for the %s connection of %s", e.Reason, e.Connection, e.AppID)
	if e.InteractionURI != "" {
		msg += ": the user must act at " + e.InteractionURI
	}
	return msg
}

// Is matches approval.ErrRequired when a person must approve the release.
func (e *InteractionRequiredError) Is(target error) bool {
	return target == approval.ErrRequired && e.Reason == ReasonApprovalRequired
}

// ToolResultText is the text of an MCP tool error for the interaction,
// written for the model to relay to its user, never the server's own words.
func (e *InteractionRequiredError) ToolResultText() string {
	conn, uri := e.Connection, e.InteractionURI
	var first, verb string
	switch e.Reason {
	case ReasonAccountNotConnected:
		first, verb = fmt.Sprintf("The user has not connected their %s account.", conn), "connect it"
	case ReasonReconnectRequired:
		first, verb = fmt.Sprintf("The user's %s account must be connected again.", conn), "reconnect it"
	case ReasonInsufficientGrantedScopes:
		first = fmt.Sprintf("The user has not granted every %s scope this call needs", conn)
		if len(e.MissingScopes) > 0 {
			first += " (" + strings.Join(e.MissingScopes, ", ") + ")"
		}
		first, verb = first+".", "grant them"
	case ReasonApprovalRequired:
		first = fmt.Sprintf("Releasing the user's %s token needs a person's approval.", conn)
		if uri != "" {
			return fmt.Sprintf("%s Open %s to review it, then call the tool again.", first, uri)
		}
		return first + " Call the tool again once it is approved."
	default:
		first = fmt.Sprintf("The user must act before this call can use their %s account (%s).", conn, e.Reason)
		if uri != "" {
			return fmt.Sprintf("%s Ask them to open %s, then call the tool again.", first, uri)
		}
		return first + " Call the tool again once they have."
	}
	if uri != "" {
		return fmt.Sprintf("%s Ask them to open %s to %s, then call the tool again.", first, uri, verb)
	}
	return fmt.Sprintf("%s Ask them to sign in to the app with %s, then call the tool again.", first, conn)
}

// ElicitationMessage is the message of the URL-mode elicitation that asks
// the user to open InteractionURI.
func (e *InteractionRequiredError) ElicitationMessage() string {
	conn := e.Connection
	switch e.Reason {
	case ReasonAccountNotConnected:
		return fmt.Sprintf("This call needs your %s account. Open the page to connect it.", conn)
	case ReasonReconnectRequired:
		return fmt.Sprintf("This call needs your %s account connected again. Open the page to reconnect it.", conn)
	case ReasonInsufficientGrantedScopes:
		return fmt.Sprintf("This call needs more access to your %s account. Open the page to grant it.", conn)
	case ReasonApprovalRequired:
		return fmt.Sprintf("This call needs a person's approval before your %s account is used. Open the page to review it.", conn)
	}
	return fmt.Sprintf("This call needs you to act before it can use your %s account. Open the page to continue.", conn)
}

// ElicitationID is the id an elicitation of the interaction carries: the
// approval request's id when there is one, else a random one.
func (e *InteractionRequiredError) ElicitationID() string {
	if e.ApprovalRequestID != "" {
		return e.ApprovalRequestID
	}
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// OAuthError is any other refusal of the token endpoint (pontive-spec 62
// §6.5). A denied or expired approval is access_denied with ApprovalReason
// approval_denied or approval_expired, which errors.Is matches with
// approval.ErrDenied or approval.ErrExpired; another ApprovalReason is a
// limit, approval_queue_full, approval_rate_limited or
// approval_limit_reached, under which no request was made. Code is
// unknown_error for an answer that is no OAuth error, and invalid_response
// for a 200 without a token.
type OAuthError struct {
	Status            int
	Code              string
	Description       string
	ApprovalReason    string
	ApprovalRequestID string
}

func (e *OAuthError) Error() string {
	msg := fmt.Sprintf("providertoken: %s (%d)", e.Code, e.Status)
	if e.ApprovalReason != "" {
		msg += " " + e.ApprovalReason
	}
	if e.Description != "" {
		msg += ": " + e.Description
	}
	return msg
}

// Is matches approval.ErrDenied and approval.ErrExpired for a denied or
// expired approval, and approval's limit sentinels for a limit.
func (e *OAuthError) Is(target error) bool {
	if e.Code != "access_denied" || e.ApprovalReason == "" {
		return false
	}
	switch target {
	case approval.ErrDenied:
		return e.ApprovalReason == approval.ReasonDenied
	case approval.ErrExpired:
		return e.ApprovalReason == approval.ReasonExpired
	case approval.ErrQueueFull:
		return e.ApprovalReason == approval.ReasonQueueFull
	case approval.ErrRateLimited:
		return e.ApprovalReason == approval.ReasonRateLimited
	case approval.ErrLimitReached:
		return e.ApprovalReason == approval.ReasonLimitReached
	}
	return false
}

// cacheKey is who a release is for: the user and organization the subject
// names, or the delegation grant; the app, the connection and the scopes.
type cacheKey struct {
	subject    string
	org        string
	app        string
	connection string
	scopes     string
}

type entry struct {
	token *Token
	until time.Time
	seq   uint64
}

// Client gets provider tokens for one credential. Safe for concurrent use.
type Client struct {
	cfg      Config
	provider *oidc.Provider
	now      func() time.Time

	mu     sync.Mutex
	cache  map[cacheKey]*entry
	seq    uint64
	flight flight.Group[cacheKey, *Token]
}

// New returns a client.
func New(cfg Config) (*Client, error) {
	cfg.Issuer = urlx.TrimSlash(strings.TrimSpace(cfg.Issuer))
	if _, ok := urlx.ParseAbsolute(cfg.Issuer); !ok {
		return nil, fmt.Errorf("%w: Issuer must be an absolute http(s) URL", ErrInvalidConfig)
	}
	if !strings.HasPrefix(cfg.ClientID, "agt_") && !strings.HasPrefix(cfg.ClientID, "sa_") {
		return nil, fmt.Errorf("%w: ClientID must be an agent's id (agt_…) or a service account's (sa_…)", ErrInvalidConfig)
	}
	if (cfg.ClientSecret == "") == (cfg.ClientAssertion == nil) {
		return nil, fmt.Errorf("%w: set one of ClientSecret and ClientAssertion", ErrInvalidConfig)
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultTimeout}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Client{cfg: cfg, provider: oidc.New(cfg.Issuer, client, logger, nil), now: time.Now, cache: map[cacheKey]*entry{}}, nil
}

// Get returns the user's provider token for the connection: a kept release
// when there is one, else a new one from the token endpoint. A user who must
// act first is an *InteractionRequiredError; any other refusal an
// *OAuthError; a Request it cannot send wraps ErrInvalidRequest.
func (c *Client) Get(ctx context.Context, req Request) (*Token, error) {
	if err := check(req); err != nil {
		return nil, err
	}
	key, keyed := keyOf(req)
	if !keyed {
		return c.exchange(ctx, req)
	}
	if t, ok := c.cached(key); ok {
		return t.clone(), nil
	}
	t, err := c.flight.Do(ctx, key, func(ctx context.Context) (*Token, error) {
		if t, ok := c.cached(key); ok {
			return t, nil
		}
		t, err := c.exchange(ctx, req)
		if err != nil {
			return nil, err
		}
		c.store(key, t)
		return t, nil
	})
	if err != nil {
		return nil, err
	}
	return t.clone(), nil
}

func check(req Request) error {
	switch {
	case req.AppID == "":
		return fmt.Errorf("%w: AppID is required", ErrInvalidRequest)
	case req.Connection == "":
		return fmt.Errorf("%w: Connection is required", ErrInvalidRequest)
	case req.SubjectToken == "" && req.DelegationID == "":
		return fmt.Errorf("%w: set SubjectToken or DelegationID", ErrInvalidRequest)
	case req.SubjectToken != "" && req.DelegationID != "":
		return fmt.Errorf("%w: set one of SubjectToken and DelegationID, not both", ErrInvalidRequest)
	}
	return nil
}

// keyOf is the request's cache key; false when the subject token's claims
// cannot be read, which is never kept.
func keyOf(req Request) (cacheKey, bool) {
	scopes := slices.Clone(req.Scopes)
	slices.Sort(scopes)
	scopes = slices.Compact(scopes)
	k := cacheKey{app: req.AppID, connection: req.Connection, scopes: strings.Join(scopes, " ")}
	if req.DelegationID != "" {
		k.subject = "dlg:" + req.DelegationID
		return k, true
	}
	sub, org, ok := subjectOf(req.SubjectToken)
	if !ok {
		return cacheKey{}, false
	}
	k.subject, k.org = "user:"+sub, org
	return k, true
}

// subjectOf reads a JWT's sub and org_id, unverified, for the cache key
// alone: the token endpoint verifies the token.
func subjectOf(token string) (sub, org string, ok bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", "", false
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return "", "", false
	}
	var claims map[string]json.RawMessage
	if json.Unmarshal(payload, &claims) != nil {
		return "", "", false
	}
	if json.Unmarshal(claims["sub"], &sub) != nil || sub == "" {
		return "", "", false
	}
	if raw, present := claims["org_id"]; present && json.Unmarshal(raw, &org) != nil {
		org = ""
	}
	return sub, org, true
}

func (c *Client) cached(key cacheKey) (*Token, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.cache[key]
	if !ok {
		return nil, false
	}
	if !c.now().Before(e.until) {
		delete(c.cache, key)
		return nil, false
	}
	return e.token, true
}

// store keeps a release until 60 seconds before it expires and at most 5
// minutes; one expiring sooner is not kept.
func (c *Client) store(key cacheKey, t *Token) {
	now := c.now()
	until := now.Add(maxAge)
	if !t.ExpiresAt.IsZero() {
		if before := t.ExpiresAt.Add(-expirySkew); before.Before(until) {
			until = before
		}
	}
	if !now.Before(until) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.cache[key]; !ok && len(c.cache) >= maxEntries {
		c.evict(now)
	}
	c.seq++
	c.cache[key] = &entry{token: t, until: until, seq: c.seq}
}

// evict drops the expired entries, then the oldest if none were.
func (c *Client) evict(now time.Time) {
	var oldest *cacheKey
	var oldestSeq uint64
	for k, e := range c.cache {
		if !now.Before(e.until) {
			delete(c.cache, k)
			continue
		}
		if oldest == nil || e.seq < oldestSeq {
			kk := k
			oldest, oldestSeq = &kk, e.seq
		}
	}
	if len(c.cache) >= maxEntries && oldest != nil {
		delete(c.cache, *oldest)
	}
}

// exchange is one request to the token endpoint.
func (c *Client) exchange(ctx context.Context, req Request) (*Token, error) {
	form := url.Values{
		"grant_type":           {GrantTypeTokenExchange},
		"requested_token_type": {TokenType},
		"app_id":               {req.AppID},
		"connection":           {req.Connection},
	}
	if req.DelegationID != "" {
		form.Set("subject_token", req.DelegationID)
		form.Set("subject_token_type", SubjectTokenTypeDelegationGrant)
	} else {
		form.Set("subject_token", req.SubjectToken)
		form.Set("subject_token_type", SubjectTokenTypeAccessToken)
	}
	if len(req.Scopes) > 0 {
		form.Set("scope", strings.Join(req.Scopes, " "))
	}
	if req.Purpose != "" {
		form.Set("purpose", req.Purpose)
	}
	if req.AgentInstance != "" {
		form.Set("agent_instance", req.AgentInstance)
	}
	if c.cfg.ClientAssertion != nil {
		assertion, err := c.cfg.ClientAssertion(ctx)
		if err != nil {
			return nil, fmt.Errorf("providertoken: the client assertion: %w", err)
		}
		form.Set("client_assertion_type", ClientAssertionTypeJWT)
		form.Set("client_assertion", assertion)
	}
	d, err := c.provider.Discover(ctx)
	if err != nil {
		return nil, err
	}
	var res struct {
		AccessToken        string   `json:"access_token"`
		ExpiresIn          *float64 `json:"expires_in"`
		Scope              string   `json:"scope"`
		ConnectedAccountID string   `json:"connected_account_id"`
	}
	err = c.provider.PostForm(ctx, d.TokenEndpoint, c.cfg.ClientID, c.cfg.ClientSecret, form, &res)
	var te *oidc.TokenEndpointError
	if errors.As(err, &te) {
		return nil, refusal(te, req)
	}
	if err != nil {
		return nil, err
	}
	if res.AccessToken == "" {
		return nil, &OAuthError{Status: http.StatusOK, Code: "invalid_response", Description: "the token endpoint answered without an access_token"}
	}
	t := &Token{AccessToken: res.AccessToken, Scopes: strings.Fields(res.Scope), ConnectedAccountID: res.ConnectedAccountID}
	if res.ExpiresIn != nil {
		t.ExpiresAt = c.now().Add(time.Duration(*res.ExpiresIn * float64(time.Second)))
	}
	return t, nil
}

// refusal is the error a token endpoint refusal stands for, with the fields
// Pontive adds beside RFC 6749's, each read on its own so one malformed field
// loses no other.
func refusal(te *oidc.TokenEndpointError, req Request) error {
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(te.Body, &fields)
	str := func(name string) string {
		var s string
		_ = json.Unmarshal(fields[name], &s)
		return s
	}
	if te.Code == "interaction_required" {
		var missing []string
		_ = json.Unmarshal(fields["missing_scopes"], &missing)
		return &InteractionRequiredError{
			Status:            te.Status,
			Reason:            str("interaction_reason"),
			InteractionURI:    str("interaction_uri"),
			MissingScopes:     missing,
			ApprovalRequestID: str("approval_request_id"),
			AppID:             req.AppID,
			Connection:        req.Connection,
		}
	}
	return &OAuthError{
		Status:            te.Status,
		Code:              te.Code,
		Description:       te.Description,
		ApprovalReason:    str("approval_reason"),
		ApprovalRequestID: str("approval_request_id"),
	}
}
