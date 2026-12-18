package resourceserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pontivehq/pontive-go/internal/jwtverify"
	"github.com/pontivehq/pontive-go/internal/mgmt"
	"github.com/pontivehq/pontive-go/internal/oidc"
	"github.com/pontivehq/pontive-go/internal/urlx"
)

const (
	prmPath          = "/.well-known/oauth-protected-resource"
	asPath           = "/.well-known/oauth-authorization-server"
	metadataTTL      = 5 * time.Minute
	asMetadataTTL    = 10 * time.Minute
	defaultTimeout   = 10 * time.Second
	accessTokenType  = "at+jwt"
	warnPrefix       = "[pontive] "
	maxMetadataBytes = 1 << 20
)

// oidcScopes are OIDC's own scopes, which a token may carry beside the API's.
var oidcScopes = map[string]bool{"openid": true, "profile": true, "email": true, "address": true, "phone": true, "offline_access": true}

// ResourceServer verifies Pontive access tokens for one API and serves its
// metadata. Per request it calls nothing but the cached keys. Safe for
// concurrent use; create one per API and share it.
type ResourceServer struct {
	issuers          []string
	resource         string
	leeway           time.Duration
	algorithms       []string
	unlistedTools    UnlistedTools
	bodyLimit        int64
	client           *http.Client
	logger           *slog.Logger
	now              func() time.Time
	cfg              Config
	location         *location
	providers        map[string]*oidc.Provider
	configuredScopes []string
	configuredTools  toolMap

	tokens        *mgmt.TokenSource
	fetchedMeta   *cached[*ProtectedResourceMetadata]
	fetchedTools  *cached[toolMap]
	asMetadata    *cached[[]byte]
	warnedScopes  sync.Map
	warnedTools   sync.Map
	managementAPI string

	approvals       approvals
	warnedApprovals sync.Map
}

type location struct {
	url   string
	paths []string
}

// New returns a resource server for cfg.
func New(cfg Config) (*ResourceServer, error) {
	issuers := make([]string, 0, len(cfg.Issuers))
	for _, iss := range cfg.Issuers {
		iss = urlx.TrimSlash(strings.TrimSpace(iss))
		if iss == "" {
			return nil, fmt.Errorf("%w: an issuer is empty", ErrInvalidConfig)
		}
		issuers = append(issuers, iss)
	}
	if len(issuers) == 0 {
		return nil, fmt.Errorf("%w: Issuers is required", ErrInvalidConfig)
	}
	if cfg.Resource == "" {
		return nil, fmt.Errorf("%w: Resource is required", ErrInvalidConfig)
	}
	for _, alg := range cfg.Algorithms {
		if !slices.Contains([]string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"}, alg) {
			return nil, fmt.Errorf("%w: algorithm %q is not an accepted signature algorithm", ErrInvalidConfig, alg)
		}
	}

	rs := &ResourceServer{
		issuers:       issuers,
		resource:      cfg.Resource,
		leeway:        cfg.Leeway,
		algorithms:    cfg.Algorithms,
		unlistedTools: cfg.UnlistedTools,
		bodyLimit:     cfg.ToolCallBodyLimit,
		client:        cfg.HTTPClient,
		logger:        cfg.Logger,
		now:           cfg.now,
		cfg:           cfg,
		location:      metadataLocation(cfg.Resource),
		providers:     make(map[string]*oidc.Provider, len(issuers)),
	}
	switch {
	case rs.leeway == 0:
		rs.leeway = DefaultLeeway
	case rs.leeway < 0:
		rs.leeway = 0
	}
	if rs.unlistedTools == "" {
		rs.unlistedTools = UnlistedToolsDeny
	}
	if rs.unlistedTools != UnlistedToolsDeny && rs.unlistedTools != UnlistedToolsAllow {
		return nil, fmt.Errorf("%w: UnlistedTools is %q", ErrInvalidConfig, rs.unlistedTools)
	}
	if rs.bodyLimit <= 0 {
		rs.bodyLimit = DefaultToolCallBodyLimit
	}
	if rs.client == nil {
		rs.client = &http.Client{Timeout: defaultTimeout}
	}
	if rs.logger == nil {
		rs.logger = slog.Default()
	}
	if rs.now == nil {
		rs.now = time.Now
	}
	for _, iss := range issuers {
		rs.providers[iss] = oidc.New(iss, rs.client, rs.logger, rs.now)
	}
	for _, s := range cfg.Scopes {
		rs.configuredScopes = append(rs.configuredScopes, s.Key)
	}
	rs.configuredTools = toolMapOf(cfg.Scopes)

	if f := cfg.MetadataFetch; f != nil {
		if rs.location == nil {
			return nil, fmt.Errorf("%w: metadata is only served for an http(s) resource identifier", ErrInvalidConfig)
		}
		if f.APIID == "" || f.ManagementURL == "" || f.Credential == nil {
			return nil, fmt.Errorf("%w: MetadataFetch needs APIID, Credential and ManagementURL", ErrInvalidConfig)
		}
		rs.managementAPI = mgmt.Base(f.ManagementURL)
		rs.tokens = mgmt.NewTokenSource(f.Credential, f.ManagementURL, issuers[0], rs.client, rs.logger)
		rs.fetchedMeta = newCached(metadataTTL, "resource metadata", rs.logger, rs.now, rs.fetchMetadata)
		if len(rs.configuredTools.scopes) == 0 {
			rs.fetchedTools = newCached(metadataTTL, "api scopes", rs.logger, rs.now, rs.fetchToolMap)
		}
	}
	rs.asMetadata = newCached(asMetadataTTL, "authorization server metadata", rs.logger, rs.now, rs.fetchASMetadata)
	if err := rs.newApprovals(cfg); err != nil {
		return nil, err
	}
	return rs, nil
}

// Resource is the API identifier tokens must carry in aud.
func (rs *ResourceServer) Resource() string { return rs.resource }

// Issuers are the accepted issuers.
func (rs *ResourceServer) Issuers() []string { return slices.Clone(rs.issuers) }

// Leeway is the clock skew allowed on exp and nbf.
func (rs *ResourceServer) Leeway() time.Duration { return rs.leeway }

// MetadataURL is the metadata's URL, named in every challenge; "" for an
// identifier that is not an http(s) URL.
func (rs *ResourceServer) MetadataURL() string {
	if rs.location == nil {
		return ""
	}
	return rs.location.url
}

// MetadataPaths are the paths the metadata is served at: the RFC 9728 §3.1
// path-suffixed one first.
func (rs *ResourceServer) MetadataPaths() []string {
	if rs.location == nil {
		return nil
	}
	return slices.Clone(rs.location.paths)
}

// metadataLocation is where the metadata lives for an http(s) identifier
// (RFC 9728 §3.1), or nil for any other.
func metadataLocation(resource string) *location {
	u, ok := urlx.ParseAbsolute(resource)
	if !ok {
		return nil
	}
	suffix := urlx.TrimSlash(u.EscapedPath())
	loc := &location{url: urlx.Origin(u) + prmPath + suffix}
	if suffix != "" {
		loc.paths = []string{prmPath + suffix, prmPath}
	} else {
		loc.paths = []string{prmPath}
	}
	return loc
}

// --- challenges --------------------------------------------------------------

var quoteEscaper = regexp.MustCompile(`[\\"]`)

func quote(s string) string {
	return `"` + quoteEscaper.ReplaceAllString(s, `\$0`) + `"`
}

func (rs *ResourceServer) challenge(scopes []string, invalid bool) string {
	var params []string
	if rs.location != nil {
		params = append(params, "resource_metadata="+quote(rs.location.url))
	}
	if len(scopes) > 0 {
		params = append(params, "scope="+quote(strings.Join(scopes, " ")))
	}
	if invalid {
		params = append(params, `error="invalid_token"`)
	}
	if len(params) == 0 {
		return "Bearer"
	}
	return "Bearer " + strings.Join(params, ", ")
}

// unauthorized is the 401 of a request with no token, cause nil, or one
// that failed: its description names the cause in stable words
// (invalidTokenDescription), and the cause stays for Error and Unwrap.
func (rs *ResourceServer) unauthorized(scopes []string, cause error) *BearerError {
	if cause == nil {
		return &BearerError{
			Status:          http.StatusUnauthorized,
			WWWAuthenticate: rs.challenge(scopes, false),
			Description:     "a bearer token is required",
		}
	}
	return &BearerError{
		Status:          http.StatusUnauthorized,
		Code:            CodeInvalidToken,
		WWWAuthenticate: rs.challenge(scopes, true),
		Description:     invalidTokenDescription(cause),
		cause:           cause,
	}
}

func (rs *ResourceServer) insufficientScope(scopes []string, description string) *BearerError {
	params := []string{`error="insufficient_scope"`, "scope=" + quote(strings.Join(scopes, " "))}
	if rs.location != nil {
		params = append(params, "resource_metadata="+quote(rs.location.url))
	}
	return &BearerError{
		Status:          http.StatusForbidden,
		Code:            CodeInsufficientScope,
		WWWAuthenticate: "Bearer " + strings.Join(params, ", "),
		Description:     description,
	}
}

func (rs *ResourceServer) insufficientPermission(description string) *BearerError {
	challenge := `Bearer error="insufficient_permission"`
	if rs.location != nil {
		challenge += ", resource_metadata=" + quote(rs.location.url)
	}
	return &BearerError{
		Status:          http.StatusForbidden,
		Code:            CodeInsufficientPermission,
		WWWAuthenticate: challenge,
		Description:     description,
	}
}

// --- verification ------------------------------------------------------------

// bearerPattern reads the token from Authorization: Bearer …, the only
// bearer method this server supports.
var bearerPattern = regexp.MustCompile(`(?i)^Bearer +([^ ]+) *$`)

// Verify verifies the request's bearer token. It returns a *BearerError when
// the token is missing, fails, or lacks something opts require, and
// ErrKeysUnavailable (wrapped) when the issuer's keys cannot be fetched. A
// required permission held only with a person's approval is checked with
// Pontive: an *approval.RequiredError while the approval is needed.
func (rs *ResourceServer) Verify(r *http.Request, opts ...BearerOptions) (*Principal, error) {
	return rs.VerifyAuthorization(r.Context(), r.Header.Get("Authorization"), opts...)
}

// VerifyAuthorization verifies the bearer token of an Authorization header's
// value, as Verify verifies a request's, for a caller that holds the header
// but no http.Request, such as an Envoy external authorization server. A
// value that is not "Bearer <token>", or none, is no token: a *BearerError
// 401 with no error code, its challenge naming opts' scopes, which
// ErrMissingToken matches. Its answers are Verify's; ErrorResponse turns
// them into the middleware's.
func (rs *ResourceServer) VerifyAuthorization(ctx context.Context, authorization string, opts ...BearerOptions) (*Principal, error) {
	m := bearerPattern.FindStringSubmatch(authorization)
	if m == nil {
		return nil, rs.unauthorized(firstOptions(opts).Scopes, nil)
	}
	return rs.VerifyToken(ctx, m[1], opts...)
}

// VerifyToken verifies a raw access token, as Verify does.
func (rs *ResourceServer) VerifyToken(ctx context.Context, token string, opts ...BearerOptions) (*Principal, error) {
	o := firstOptions(opts)
	required := o.Scopes

	parsed, err := jwtverify.Parse(token)
	if err != nil {
		return nil, rs.unauthorized(required, err)
	}
	iss, _ := parsed.Payload["iss"].(string)
	iss = urlx.TrimSlash(iss)
	provider, ok := rs.providers[iss]
	if !ok {
		// Refused before anything is fetched: a token naming any issuer
		// cannot make this server call out.
		return nil, rs.unauthorized(required, ErrIssuer)
	}

	claims, err := jwtverify.Verify(ctx, parsed, provider.Keys(), jwtverify.Expect{
		Issuer:   iss,
		Audience: rs.resource,
		// An access token (RFC 9068). An ID token is never one, and its
		// audience is the client besides.
		Type:       accessTokenType,
		Leeway:     rs.leeway,
		Algorithms: rs.algorithms,
		Required:   []string{"sub"},
	}, rs.now())
	if err != nil {
		if errors.Is(err, jwtverify.ErrKeysUnavailable) || ctx.Err() != nil {
			return nil, err
		}
		return nil, rs.unauthorized(required, err)
	}

	p, err := principalOf(token, claims)
	if err != nil {
		return nil, rs.unauthorized(required, err)
	}
	p.Audience = rs.resource

	rs.warnUnknownScopes(p.Scopes)

	for _, s := range required {
		if !p.HasScope(s) {
			return nil, rs.insufficientScope(required, "the token lacks a scope this route needs")
		}
	}
	for _, role := range o.Roles {
		if !p.HasRole(role) {
			return nil, rs.insufficientPermission(fmt.Sprintf("the token lacks the role %q this route needs", role))
		}
	}
	var gated []string
	for _, perm := range o.Permissions {
		switch {
		case p.HasPermission(perm):
		case p.NeedsApproval(perm):
			gated = append(gated, perm)
		default:
			return nil, rs.insufficientPermission(fmt.Sprintf("the token lacks the permission %q this route needs", perm))
		}
	}
	// Only once everything else is held: an action check may spend an
	// approval, which a refusal after it would waste.
	for _, perm := range gated {
		ok, err := rs.HasPermission(ctx, p, perm)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, rs.insufficientPermission(fmt.Sprintf("the token lacks the permission %q this route needs", perm))
		}
	}
	return p, nil
}

func principalOf(token string, claims map[string]any) (*Principal, error) {
	sub, _ := claims["sub"].(string)
	prefix, _, found := strings.Cut(sub, "_")
	kind, ok := kinds[prefix]
	if !found || !ok {
		return nil, ErrSubject
	}

	p := &Principal{
		Sub:         sub,
		Kind:        kind,
		Roles:       stringArray(claims["roles"]),
		Permissions: stringArray(claims["permissions"]),
		Scopes:      []string{},

		ApprovalPermissions: stringList(claims["approval_permissions"]),
		ApprovalScopes:      stringList(claims["approval_scopes"]),
		Token:               token,
		Claims:              claims,
		passed:              &passedCalls{},
	}
	if s, ok := claims["client_id"].(string); ok {
		p.ClientID = s
	} else if s, ok := claims["azp"].(string); ok {
		p.ClientID = s
	}
	if s, ok := claims["org_id"].(string); ok {
		p.OrgID = s
	}
	if s, ok := claims["scope"].(string); ok {
		p.Scopes = strings.Fields(s)
	}
	if s, ok := claims["agent_instance"].(string); ok && kind == KindAgent {
		p.AgentInstance = s
	}
	p.ThirdPartyClient = thirdPartyClientOf(claims["third_party_client"])
	if exp, ok := jwtverify.NumericDate(claims["exp"]); ok {
		p.ExpiresAt = exp
	}

	act, _ := claims["act"].(map[string]any)
	actorSub, _ := act["sub"].(string)
	switch {
	case strings.HasPrefix(actorSub, "agt_"):
		p.IsDelegated = true
		p.Actor = &Actor{Sub: actorSub, Kind: KindAgent}
		if s, ok := act["agent_instance"].(string); ok {
			p.Actor.AgentInstance = s
		}
	case strings.HasPrefix(actorSub, "sa_"):
		p.Actor = &Actor{Sub: actorSub, Kind: KindServiceAccount}
	case actorSub != "":
		// An act this server does not know how to evaluate: refuse it rather
		// than let the subject's authority stand for an unknown caller.
		return nil, ErrActor
	}
	return p, nil
}

// thirdPartyClientOf reads the third_party_client claim, { id, origin }; nil
// when the token carries none, or one without an id.
func thirdPartyClientOf(v any) *ThirdPartyClient {
	claim, _ := v.(map[string]any)
	id, _ := claim["id"].(string)
	if id == "" {
		return nil
	}
	origin, _ := claim["origin"].(string)
	return &ThirdPartyClient{ID: id, Origin: origin}
}

func stringArray(v any) []string {
	arr, _ := v.([]any)
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// stringList is a string array, or a space-separated string as scope is.
func stringList(v any) []string {
	if s, ok := v.(string); ok {
		return strings.Fields(s)
	}
	return stringArray(v)
}

// warnUnknownScopes logs, once per scope, a verified token's scope the
// configuration does not list: configuration drift.
func (rs *ResourceServer) warnUnknownScopes(scopes []string) {
	known := map[string]bool{}
	for _, s := range rs.configuredScopes {
		known[s] = true
	}
	if rs.fetchedMeta != nil {
		if last, ok := rs.fetchedMeta.Last(); ok {
			for _, s := range last.ScopesSupported {
				known[s] = true
			}
		}
	}
	// Nothing declared, nothing to drift from.
	if len(known) == 0 {
		return
	}
	for _, s := range scopes {
		if known[s] || oidcScopes[s] {
			continue
		}
		if _, seen := rs.warnedScopes.LoadOrStore(s, true); seen {
			continue
		}
		rs.logger.Warn(warnPrefix+"a verified token carries a scope this resource server's configuration does not list",
			"resource", rs.resource, "scope", s)
	}
}
