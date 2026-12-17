package resourceserver

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"slices"
	"strconv"
	"sync"
	"time"
)

// Kind is who a verified token speaks for, told apart by the subject's id prefix.
type Kind string

// The kinds of subject.
const (
	KindUser           Kind = "user"            // user_…
	KindServiceAccount Kind = "service_account" // sa_…
	KindAgent          Kind = "agent"           // agt_…
)

var kinds = map[string]Kind{"user": KindUser, "sa": KindServiceAccount, "agt": KindAgent}

// Actor is who acts for the subject, from the token's act claim (RFC 8693 §4.1).
type Actor struct {
	// Sub is agt_… for an agent acting for its delegator, sa_… for an API's
	// backend calling downstream for the user.
	Sub string
	// Kind is KindAgent or KindServiceAccount.
	Kind Kind
	// AgentInstance is the agent's running copy, when it named one.
	AgentInstance string
}

// The origins of a third-party client (pontive-spec 44 §8).
const (
	// OriginCIMD is a client admitted by its Client ID Metadata Document.
	OriginCIMD = "cimd"
	// OriginDCR is a client that registered itself (Dynamic Client Registration).
	OriginDCR = "dcr"
)

// ThirdPartyClient is the third-party app a token was issued to, from its
// third_party_client claim (pontive-spec 44 §8, §11).
type ThirdPartyClient struct {
	// ID is the app's app_… id. Usage is attributed to it, never to the
	// token's client_id, which for a CIMD client is its metadata document's
	// URL.
	ID string
	// Origin is how the client was admitted: OriginCIMD or OriginDCR.
	Origin string
}

// Principal is the verified caller, as a handler sees it.
//
// Branch on IsDelegated. A delegated principal is an agent acting for a user:
// Sub is the user, Actor is the agent, and its authority is the intersection
// of both, never the user's alone. Do not read or write your own data by Sub
// alone for a delegated principal: check by token with the authz package,
// which evaluates the pair.
type Principal struct {
	// Sub is user_…, sa_… or agt_…: whom the token speaks for. For a
	// delegated principal it is the delegator, not the caller.
	Sub string
	// Kind comes from Sub's prefix. A delegated token's subject is a user.
	Kind Kind
	// ClientID is the client the token was issued to (client_id, else azp).
	ClientID string
	// OrgID is the organization the token is scoped to, when it is.
	OrgID string
	// Roles are the token's roles. For a delegated token Pontive has already
	// intersected them (the delegator's roles the agent also holds).
	Roles []string
	// Permissions are the token's permissions, intersected the same way.
	// A permission a rule requires approval for is not among them, but in
	// ApprovalPermissions.
	Permissions []string
	// ApprovalPermissions are permissions the caller holds but a rule requires
	// a person's approval for (pontive-spec 51 §10.1): approval_permissions.
	// ResourceServer.HasPermission and BearerOptions.Permissions make the
	// action check for them.
	ApprovalPermissions []string
	// ApprovalScopes are the token's scopes whose tools need a person's
	// approval (pontive-spec 51 §10.2): approval_scopes. RequireToolScopes
	// checks a call to such a tool with Pontive.
	ApprovalScopes []string
	// Scopes are the token's granted scopes.
	Scopes []string
	// AgentInstance is the agent instance, when the subject itself is an agent.
	AgentInstance string
	// ThirdPartyClient is the third-party app the token was issued to, from
	// its third_party_client claim; nil for a first-party app's token. A
	// token a service account relayed carries the one the exchange copied
	// from the subject token.
	ThirdPartyClient *ThirdPartyClient
	// Token is the raw access token, to check permissions by token or call
	// downstream.
	Token string
	// Audience is the API's identifier the token was verified for: the
	// resource server's Resource, which the token's aud holds. A check by
	// token and a decision send it as audience, so Pontive refuses a token
	// minted for another API too, invalid_token (pontive-spec 58 §12
	// finding 2).
	Audience string
	// ExpiresAt is the token's exp.
	ExpiresAt time.Time
	// Claims are every claim of the verified token: the claims template's
	// beside the standard ones the fields above are read from. A claim is
	// whatever the issuer wrote, so check its type before using it.
	Claims map[string]any
	// IsDelegated is true for an agent's token for a user (act.sub is agt_…).
	IsDelegated bool
	// Actor is the agent of a delegated principal, or the service account
	// conduit of an undelegated one (profile (a): only the subject is
	// evaluated). Nil without an act claim.
	Actor *Actor

	// passed are the tools/call messages AuthorizeToolCalls let through on
	// the approval gate, after a check or by a continuation: a handler gate
	// does not ask about them again.
	passed *passedCalls
}

// passedCalls are calls let through at the HTTP layer, by JSON-RPC id and
// tool name, each forgotten once a handler gate has seen it.
type passedCalls struct {
	mu   sync.Mutex
	keys map[string]bool
}

// callKey is a call's id and tool name; "" for an id that is not a string or
// a number. The number 7 and 7.0 are one id, as an MCP SDK reads them.
func callKey(id json.RawMessage, name string) string {
	var v any
	d := json.NewDecoder(bytes.NewReader(id))
	d.UseNumber()
	if d.Decode(&v) != nil {
		return ""
	}
	switch v := v.(type) {
	case string:
		return "s:" + v + "\x00" + name
	case json.Number:
		if i, err := v.Int64(); err == nil {
			return "n:" + strconv.FormatInt(i, 10) + "\x00" + name
		}
		if f, err := v.Float64(); err == nil && f == math.Trunc(f) && math.Abs(f) < 1<<63 {
			return "n:" + strconv.FormatInt(int64(f), 10) + "\x00" + name
		}
		return "n:" + v.String() + "\x00" + name
	}
	return ""
}

func (p *Principal) markPassed(id json.RawMessage, name string) {
	key := callKey(id, name)
	if p.passed == nil || key == "" {
		return
	}
	p.passed.mu.Lock()
	defer p.passed.mu.Unlock()
	if p.passed.keys == nil {
		p.passed.keys = map[string]bool{}
	}
	p.passed.keys[key] = true
}

// takePassed reports whether the call was let through at the HTTP layer,
// and forgets it: one HTTP pass excuses one handler check.
func (p *Principal) takePassed(id json.RawMessage, name string) bool {
	key := callKey(id, name)
	if p.passed == nil || key == "" {
		return false
	}
	p.passed.mu.Lock()
	defer p.passed.mu.Unlock()
	if !p.passed.keys[key] {
		return false
	}
	delete(p.passed.keys, key)
	return true
}

// HasScope reports whether the token was granted scope.
func (p *Principal) HasScope(scope string) bool { return slices.Contains(p.Scopes, scope) }

// HasRole reports whether the token carries role.
func (p *Principal) HasRole(role string) bool { return slices.Contains(p.Roles, role) }

// HasPermission reports whether the token carries permission, from its
// claims alone. A permission in ApprovalPermissions is not carried: use
// ResourceServer.HasPermission, which asks Pontive for the approval.
func (p *Principal) HasPermission(permission string) bool {
	return slices.Contains(p.Permissions, permission)
}

// NeedsApproval reports whether permission is held only with a person's
// approval (it is in ApprovalPermissions).
func (p *Principal) NeedsApproval(permission string) bool {
	return slices.Contains(p.ApprovalPermissions, permission)
}

// ClaimString returns a string claim, and whether it was one.
func (p *Principal) ClaimString(name string) (string, bool) {
	s, ok := p.Claims[name].(string)
	return s, ok
}

type principalKey struct{}

// WithPrincipal returns ctx carrying p.
func WithPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// PrincipalFrom returns the principal RequireBearer verified, or nil.
func PrincipalFrom(ctx context.Context) *Principal {
	p, _ := ctx.Value(principalKey{}).(*Principal)
	return p
}
