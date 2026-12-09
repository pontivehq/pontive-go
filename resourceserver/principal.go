package resourceserver

import (
	"context"
	"slices"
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
	// Token is the raw access token, to check permissions by token or call
	// downstream.
	Token string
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
