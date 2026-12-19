package approval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/pontivehq/pontive-go/internal/oidc"
	"github.com/pontivehq/pontive-go/internal/urlx"
)

// CIBA (pontive-spec 51 §9): OpenID Client-Initiated Backchannel
// Authentication Core 1.0, poll mode, for an agent acting for a user.

const (
	// GrantTypeCIBA is the token endpoint's grant for a CIBA request.
	GrantTypeCIBA = "urn:openid:params:grant-type:ciba"
	// AuthorizationDetailsType is the one authorization_details type a CIBA
	// request carries.
	AuthorizationDetailsType = "pontive_action"
	// ClientAssertionTypeJWT is the client_assertion_type of private_key_jwt
	// and of a federated assertion.
	ClientAssertionTypeJWT = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

	defaultInterval = 5 * time.Second
	slowDownStep    = 5 * time.Second
	defaultTimeout  = 10 * time.Second
	cancelTimeout   = 5 * time.Second
)

// CIBAConfig is what an agent needs to ask for approvals. Issuer and ClientID
// are required, with one of ClientSecret and ClientAssertion.
type CIBAConfig struct {
	// Issuer is the instance's issuer, its auth domain.
	Issuer string
	// ClientID is the agent's id (agt_…). Only agents use CIBA.
	ClientID string
	// ClientSecret is the agent's client secret, sent with HTTP Basic.
	ClientSecret string
	// ClientAssertion returns a client_assertion per call instead of a
	// secret: a private_key_jwt the agent signs (iss and sub its id, aud the
	// issuer, a fresh jti) or a token a trusted issuer signed for it
	// (federation). Called for every request, since assertions are single use.
	ClientAssertion func(ctx context.Context) (string, error)
	// HTTPClient calls the issuer. A client with a 10-second timeout when nil.
	HTTPClient *http.Client
	// Logger is slog.Default() when nil.
	Logger *slog.Logger
}

// ErrInvalidConfig is wrapped by every configuration error NewCIBA returns.
var ErrInvalidConfig = errors.New("approval: invalid configuration")

// CIBA asks a person for an approval in advance, as an agent acting for
// them: Start sends the request to /oauth2/bc-authorize, which notifies the
// approvers, and Poll waits on the token endpoint until they decide. Safe for
// concurrent use.
type CIBA struct {
	cfg      CIBAConfig
	provider *oidc.Provider
	logger   *slog.Logger
	sleep    func(ctx context.Context, d time.Duration) error
	now      func() time.Time
}

// NewCIBA returns a CIBA client.
func NewCIBA(cfg CIBAConfig) (*CIBA, error) {
	cfg.Issuer = urlx.TrimSlash(strings.TrimSpace(cfg.Issuer))
	if _, ok := urlx.ParseAbsolute(cfg.Issuer); !ok {
		return nil, fmt.Errorf("%w: Issuer must be an absolute http(s) URL", ErrInvalidConfig)
	}
	if !strings.HasPrefix(cfg.ClientID, "agt_") {
		return nil, fmt.Errorf("%w: ClientID must be an agent's id (agt_…): only agents use CIBA", ErrInvalidConfig)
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
	return &CIBA{cfg: cfg, provider: oidc.New(cfg.Issuer, client, logger, nil), logger: logger, sleep: sleep, now: time.Now}, nil
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Action is what an approval is for (pontive-spec 51 §4.2): a permission on
// a resource type, a scope of a registered API, or the release of a user's
// provider token on an app's connection (pontive-spec 62 §8.1).
type Action struct {
	// Type is "permission", "scope" or "connection".
	Type string `json:"type"`
	// ResourceType and Permission, for a permission.
	ResourceType string `json:"resource_type,omitempty"`
	Permission   string `json:"permission,omitempty"`
	// APIID and Scope, for a scope.
	APIID string `json:"api_id,omitempty"`
	Scope string `json:"scope,omitempty"`
	// AppID and Connection, for a connection: the app and its connection's
	// slug.
	AppID      string `json:"app_id,omitempty"`
	Connection string `json:"connection,omitempty"`
}

// PermissionAction is the action of a permission on a resource type.
func PermissionAction(resourceType, permission string) Action {
	return Action{Type: "permission", ResourceType: resourceType, Permission: permission}
}

// ScopeAction is the action of an API's scope (an MCP tool's, say).
func ScopeAction(apiID, scope string) Action {
	return Action{Type: "scope", APIID: apiID, Scope: scope}
}

// ConnectionAction is the action of releasing a user's provider token on an
// app's connection, such as google (pontive-spec 62 §8.3). It takes no
// Resource and no DetailsDigest: the approval is spent by the provider-token
// exchange's release (package providertoken), not by the token CIBA issues.
func ConnectionAction(appID, connection string) Action {
	return Action{Type: "connection", AppID: appID, Connection: connection}
}

// Resource is the resource a permission's approval is for.
type Resource struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// BackchannelRequest is a CIBA authentication request (pontive-spec 51
// §9.2). Name the user with LoginHint or LoginHintToken, and the action.
type BackchannelRequest struct {
	// LoginHint is the user's id (user_…); the agent needs a live delegation
	// from them in the organization.
	LoginHint string
	// LoginHintToken is instead an access token of the user's, one token
	// exchange would take as the subject token.
	LoginHintToken string
	// OrganizationID is the organization to act in, as for token exchange.
	OrganizationID string
	// BindingMessage is shown with the summary, at most 64 characters.
	BindingMessage string
	// Action is what the approval is for. Required.
	Action Action
	// Resource is the resource, for a permission; nil for a scope.
	Resource *Resource
	// Summary is shown to the approver, 1 to 200 characters.
	Summary string
	// DetailsDigest binds the approval to one call: Digest of its details,
	// as the resource server will compute them.
	DetailsDigest string
	// RequestedExpiry is how long the request may stay pending, capped by
	// the matching rules. Pontive's default (10 minutes) when zero.
	RequestedExpiry time.Duration
	// TokenResource and Scopes are for the token issued on approval, as for
	// token exchange: the API's identifier and its scopes.
	TokenResource string
	Scopes        []string
}

// Pending is a started CIBA request.
type Pending struct {
	// AuthReqID is the approval request's id (apr_…).
	AuthReqID string
	// ExpiresAt is when it stops waiting for a decision.
	ExpiresAt time.Time
	// Interval is how long to wait between polls.
	Interval time.Duration
}

// Token is the delegated token issued once the person approved: an ordinary
// access token, at most 15 minutes, no refresh token. The approval is spent
// by the resource server's check, not by holding the token.
type Token struct {
	AccessToken string
	TokenType   string
	ExpiresAt   time.Time
	Scope       string
	// AuthorizationDetails echo the action, with its approval_request_id.
	AuthorizationDetails json.RawMessage
	// ApprovalRequestID is the approval request the token was issued on.
	ApprovalRequestID string
}

// OAuthError is a refusal from /oauth2/bc-authorize or the token endpoint.
// errors.Is matches ErrDenied for access_denied (the approver denied, the
// request was canceled, or there is no delegation) and ErrExpired for
// expired_token.
type OAuthError struct {
	Status      int
	Code        string
	Description string
}

func (e *OAuthError) Error() string {
	if e.Description == "" {
		return fmt.Sprintf("approval: %s (%d)", e.Code, e.Status)
	}
	return fmt.Sprintf("approval: %s (%d): %s", e.Code, e.Status, e.Description)
}

// Is matches ErrDenied and ErrExpired.
func (e *OAuthError) Is(target error) bool {
	switch target {
	case ErrDenied:
		return e.Code == "access_denied"
	case ErrExpired:
		return e.Code == "expired_token"
	}
	return false
}

func (c *CIBA) post(ctx context.Context, uri string, form url.Values, out any) error {
	secret := c.cfg.ClientSecret
	if c.cfg.ClientAssertion != nil {
		assertion, err := c.cfg.ClientAssertion(ctx)
		if err != nil {
			return fmt.Errorf("approval: the client assertion: %w", err)
		}
		form.Set("client_assertion_type", ClientAssertionTypeJWT)
		form.Set("client_assertion", assertion)
	}
	err := c.provider.PostForm(ctx, uri, c.cfg.ClientID, secret, form, out)
	var te *oidc.TokenEndpointError
	if errors.As(err, &te) {
		return &OAuthError{Status: te.Status, Code: te.Code, Description: te.Description}
	}
	return err
}

func (c *CIBA) backchannelEndpoint(ctx context.Context) (string, error) {
	d, err := c.provider.Discover(ctx)
	if err != nil {
		return "", err
	}
	if d.BackchannelAuthenticationEndpoint != "" {
		return d.BackchannelAuthenticationEndpoint, nil
	}
	return c.cfg.Issuer + "/oauth2/bc-authorize", nil
}

// Start sends the request (POST /oauth2/bc-authorize). Pontive checks the
// action is one the agent and the user could do now (else access_denied),
// makes the approval request and notifies its approvers.
func (c *CIBA) Start(ctx context.Context, req BackchannelRequest) (*Pending, error) {
	if req.LoginHint == "" && req.LoginHintToken == "" {
		return nil, errors.New("approval: a CIBA request names the user: LoginHint or LoginHintToken")
	}
	if req.Action.Type == "" {
		return nil, errors.New("approval: a CIBA request needs its Action")
	}
	if req.Action.Type == "connection" && (req.Resource != nil || req.DetailsDigest != "") {
		return nil, errors.New("approval: a connection action takes no Resource and no DetailsDigest")
	}
	detail := map[string]any{"type": AuthorizationDetailsType, "action": req.Action}
	if req.Resource != nil {
		detail["resource"] = req.Resource
	}
	if req.Summary != "" {
		detail["summary"] = req.Summary
	}
	if req.DetailsDigest != "" {
		detail["details_digest"] = req.DetailsDigest
	}
	details, err := json.Marshal([]any{detail})
	if err != nil {
		return nil, err
	}
	form := url.Values{"authorization_details": {string(details)}}
	set := func(k, v string) {
		if v != "" {
			form.Set(k, v)
		}
	}
	set("login_hint", req.LoginHint)
	set("login_hint_token", req.LoginHintToken)
	set("organization_id", req.OrganizationID)
	set("binding_message", req.BindingMessage)
	set("resource", req.TokenResource)
	set("scope", strings.Join(req.Scopes, " "))
	if req.RequestedExpiry > 0 {
		form.Set("requested_expiry", strconv.Itoa(int(req.RequestedExpiry.Seconds())))
	}

	endpoint, err := c.backchannelEndpoint(ctx)
	if err != nil {
		return nil, err
	}
	var res struct {
		AuthReqID string  `json:"auth_req_id"`
		ExpiresIn float64 `json:"expires_in"`
		Interval  float64 `json:"interval"`
	}
	if err := c.post(ctx, endpoint, form, &res); err != nil {
		return nil, err
	}
	if res.AuthReqID == "" {
		return nil, errors.New("approval: bc-authorize answered without an auth_req_id")
	}
	p := &Pending{AuthReqID: res.AuthReqID, Interval: defaultInterval}
	if res.Interval > 0 {
		p.Interval = time.Duration(res.Interval * float64(time.Second))
	}
	if res.ExpiresIn > 0 {
		p.ExpiresAt = c.now().Add(time.Duration(res.ExpiresIn * float64(time.Second)))
	}
	return p, nil
}

// Poll waits for the decision, polling the token endpoint with the CIBA
// grant every Interval: authorization_pending waits again, slow_down waits 5
// seconds longer from then on. It returns the token once approved; an
// *OAuthError matching ErrDenied when denied or canceled, or ErrExpired when
// nobody decided in time; or ctx's error.
func (c *CIBA) Poll(ctx context.Context, p *Pending) (*Token, error) {
	interval := p.Interval
	if interval <= 0 {
		interval = defaultInterval
	}
	for {
		if !p.ExpiresAt.IsZero() && !c.now().Before(p.ExpiresAt) {
			return nil, &OAuthError{Status: http.StatusBadRequest, Code: "expired_token", Description: "the approval request expired before a decision"}
		}
		if err := c.sleep(ctx, interval); err != nil {
			return nil, err
		}
		token, err := c.poll(ctx, p.AuthReqID)
		var oe *OAuthError
		switch {
		case err == nil:
			return token, nil
		case errors.As(err, &oe) && oe.Code == "authorization_pending":
		case errors.As(err, &oe) && oe.Code == "slow_down":
			interval += slowDownStep
		default:
			return nil, err
		}
	}
}

// poll is one token request with the CIBA grant.
func (c *CIBA) poll(ctx context.Context, authReqID string) (*Token, error) {
	d, err := c.provider.Discover(ctx)
	if err != nil {
		return nil, err
	}
	form := url.Values{"grant_type": {GrantTypeCIBA}, "auth_req_id": {authReqID}}
	var res struct {
		AccessToken          string          `json:"access_token"`
		TokenType            string          `json:"token_type"`
		ExpiresIn            float64         `json:"expires_in"`
		Scope                string          `json:"scope"`
		AuthorizationDetails json.RawMessage `json:"authorization_details"`
	}
	if err := c.post(ctx, d.TokenEndpoint, form, &res); err != nil {
		return nil, err
	}
	if res.AccessToken == "" {
		return nil, errors.New("approval: the token endpoint answered without an access_token")
	}
	t := &Token{
		AccessToken:          res.AccessToken,
		TokenType:            res.TokenType,
		Scope:                res.Scope,
		AuthorizationDetails: res.AuthorizationDetails,
		ApprovalRequestID:    authReqID,
	}
	if res.ExpiresIn > 0 {
		t.ExpiresAt = c.now().Add(time.Duration(res.ExpiresIn * float64(time.Second)))
	}
	var details []struct {
		ApprovalRequestID string `json:"approval_request_id"`
	}
	if json.Unmarshal(res.AuthorizationDetails, &details) == nil {
		for _, d := range details {
			if d.ApprovalRequestID != "" {
				t.ApprovalRequestID = d.ApprovalRequestID
				break
			}
		}
	}
	return t, nil
}

// Cancel cancels the agent's own pending request (POST
// /oauth2/bc-authorize/cancel, a Pontive extension).
func (c *CIBA) Cancel(ctx context.Context, authReqID string) error {
	endpoint, err := c.backchannelEndpoint(ctx)
	if err != nil {
		return err
	}
	return c.post(ctx, endpoint+"/cancel", url.Values{"auth_req_id": {authReqID}}, nil)
}

// RequestApproval starts a request and polls until the person decides:
// Start, then Poll. When ctx ends first, the request is canceled, so its
// approvers are not left a request nobody waits for.
func (c *CIBA) RequestApproval(ctx context.Context, req BackchannelRequest) (*Token, error) {
	p, err := c.Start(ctx, req)
	if err != nil {
		return nil, err
	}
	token, err := c.Poll(ctx, p)
	if err != nil && ctx.Err() != nil {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cancelTimeout)
		defer cancel()
		if cerr := c.Cancel(cctx, p.AuthReqID); cerr != nil {
			c.logger.Warn("[pontive] could not cancel an abandoned approval request", "auth_req_id", p.AuthReqID, "error", cerr)
		}
	}
	return token, err
}
