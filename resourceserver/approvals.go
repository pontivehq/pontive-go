package resourceserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/approval"
	"github.com/pontivehq/pontive-go/internal/authzen"
	"github.com/pontivehq/pontive-go/internal/mgmt"
	"github.com/pontivehq/pontive-go/internal/urlx"
)

// The resource types an approval check names (pontive-spec 51 §10).
const (
	// ResourceTypeAPI is a tool gate's resource: the API, by its id. Pontive
	// evaluates only the approval rules on the named scope for it.
	ResourceTypeAPI = "sys_api"
	// ResourceTypeOrganization and ResourceTypeRoot are what a token's
	// permissions are held on: its organization, else the instance.
	ResourceTypeOrganization = "org"
	ResourceTypeRoot         = "root"
)

// approvals is the resolved Approvals configuration.
type approvals struct {
	// api is nil without a credential: every gated call is then
	// approval_unavailable.
	api       *authzen.Client
	missing   string
	apiID     string
	summaries map[string]ToolSummary
	details   func(context.Context, ToolCall) (json.RawMessage, error)
	// continuations carry a gated MCP tool call across its rounds.
	continuations continuations
}

func (rs *ResourceServer) newApprovals(cfg Config) error {
	a := Approvals{}
	if cfg.Approvals != nil {
		a = *cfg.Approvals
	}
	rs.approvals = approvals{apiID: a.APIID, summaries: a.ToolSummaries, details: a.ToolDetails}
	if rs.approvals.apiID == "" && cfg.MetadataFetch != nil {
		rs.approvals.apiID = cfg.MetadataFetch.APIID
	}

	credential := a.Credential
	if credential == nil {
		if key := strings.TrimSpace(os.Getenv(pontive.EnvSecretKey)); key != "" {
			credential = pontive.SecretKey(key)
		}
	}
	rs.approvals.continuations = newContinuations(credential, a.Continuations, rs.now)
	if credential == nil {
		rs.approvals.missing = "no credential is configured (Approvals.Credential or " + pontive.EnvSecretKey + ")"
		return nil
	}

	managementURL := a.ManagementURL
	if managementURL == "" && cfg.MetadataFetch != nil {
		managementURL = cfg.MetadataFetch.ManagementURL
	}
	if managementURL == "" {
		region := ""
		if key, ok := credential.(pontive.SecretKey); ok {
			region = mgmt.SecretKeyRegion(string(key))
		}
		if region == "" {
			region = mgmt.IssuerRegion(rs.issuers[0])
		}
		if region != "" {
			managementURL = "https://api." + region + ".pontive.com"
		}
	}
	authzURL := a.AuthzURL
	if authzURL == "" && managementURL != "" {
		authzURL = authzen.URLFor(managementURL)
	}
	if authzURL == "" {
		if cfg.Approvals != nil {
			return fmt.Errorf("%w: Approvals needs a ManagementURL or AuthzURL: neither the credential nor the issuer names a region", ErrInvalidConfig)
		}
		rs.approvals.missing = "no authz host: set Approvals.ManagementURL"
		return nil
	}
	if _, ok := urlx.ParseAbsolute(authzURL); !ok {
		return fmt.Errorf("%w: the authz host %q is not an absolute http(s) URL", ErrInvalidConfig, authzURL)
	}
	if managementURL == "" {
		managementURL = authzURL
	}
	rs.approvals.api = authzen.New(authzURL, managementURL, rs.issuers[0], credential, rs.client, rs.logger)
	return nil
}

// unavailable is the refusal of a gated call that cannot be checked.
func unavailable(why, action, resourceType, resourceID, tool string) *approval.RequiredError {
	return &approval.RequiredError{
		Reason: approval.ReasonUnavailable, Message: why,
		Action: action, ResourceType: resourceType, ResourceID: resourceID, Tool: tool,
	}
}

// actionCheck asks Pontive about a gated call, by the principal's token, as
// an action check (pontive-spec 51 §6.3, §7.1): allowed when an approval is
// ready and now spent, an *approval.RequiredError while one is needed, false
// when the check denies outright.
func (rs *ResourceServer) actionCheck(ctx context.Context, p *Principal, action, resourceType, resourceID, tool string, details approval.Context) (bool, error) {
	if rs.approvals.api == nil {
		rs.warnOnce("approvals", "a call needs a person's approval, which this server cannot ask for: "+rs.approvals.missing+"; it is refused approval_unavailable")
		return false, unavailable(rs.approvals.missing, action, resourceType, resourceID, tool)
	}
	body := map[string]any{
		"subject":  authzen.TokenSubject(p.Token),
		"action":   map[string]string{"name": action},
		"resource": map[string]string{"type": resourceType, "id": resourceID},
		"context":  authzen.ActionContext(details, tool),
	}
	var d authzen.Decision
	if err := rs.approvals.api.Post(ctx, "/evaluation", body, &d); err != nil {
		switch authzen.Classify(ctx, err) {
		case authzen.Canceled:
			return false, err
		case authzen.InvalidToken:
			return false, rs.unauthorized(nil, fmt.Errorf("pontive refused the token: %w", err))
		case authzen.Refused:
			return false, nil
		}
		// The credential refused, the host failing or out of reach: the
		// call cannot be approved here, so it is refused, never let through.
		rs.logger.Warn(warnPrefix+"an approval check failed; the call is refused approval_unavailable", "action", action, "error", err)
		return false, unavailable(err.Error(), action, resourceType, resourceID, tool)
	}
	if d.Decision {
		return true, nil
	}
	if e := d.Approval(action, resourceType, resourceID, tool); e != nil {
		return false, e
	}
	return false, nil
}

// permissionObject is what a token's permissions are held on: its
// organization, else the instance (the instance claim).
func permissionObject(p *Principal) (resourceType, resourceID string) {
	if p.OrgID != "" {
		return ResourceTypeOrganization, p.OrgID
	}
	if s, ok := p.ClaimString("instance"); ok && s != "" {
		return ResourceTypeRoot, s
	}
	return "", ""
}

// HasPermission reports whether the principal may act with permission on the
// token's organization (or the instance, for a token without one), as
// BearerOptions.Permissions decides it.
//
// A permission in the token's permissions claim is held. One in
// approval_permissions (pontive-spec 51 §10.1) is held only with a person's
// approval: HasPermission makes the action check for it, by token, which
// spends a ready approval (true) or answers an *approval.RequiredError
// carrying the approval request and its URL. details is the summary the
// approver is shown and the call's digest; call it right before acting.
func (rs *ResourceServer) HasPermission(ctx context.Context, p *Principal, permission string, details ...approval.Context) (bool, error) {
	if p.HasPermission(permission) {
		return true, nil
	}
	if !p.NeedsApproval(permission) {
		return false, nil
	}
	var c approval.Context
	if len(details) > 0 {
		c = details[0]
	}
	resourceType, resourceID := permissionObject(p)
	if resourceType == "" {
		return false, unavailable("the token names neither an organization nor an instance to check the permission on", permission, "", "", "")
	}
	return rs.actionCheck(ctx, p, permission, resourceType, resourceID, "", c)
}

// gatedScope is the first of held, the token's scopes that list a tool, in
// its approval_scopes: the scope a call to the tool is gated by, or "".
func gatedScope(p *Principal, held []string) string {
	for _, s := range held {
		if slices.Contains(p.ApprovalScopes, s) {
			return s
		}
	}
	return ""
}

// gateTool asks Pontive about a tool call when a scope the principal reaches
// the tool through is in approval_scopes (pontive-spec 51 §10.2). held are the
// token's scopes that list the tool. arguments nil means the call's details
// are unknown: no digest is sent. passed is true when the gate let the call
// through here: Pontive allowed it, or it continues a call that was.
func (rs *ResourceServer) gateTool(ctx context.Context, p *Principal, name string, held []string, arguments json.RawMessage, o ToolCallOptions) (passed bool, err error) {
	gated := gatedScope(p, held)
	if gated == "" {
		return false, nil
	}
	// A call the HTTP layer already let through is not asked about again.
	if len(o.CallID) > 0 && p.takePassed(o.CallID, name) {
		return false, nil
	}
	// Nor is a later round of a call the gate let through (MCP 2026-07-28).
	if o.RequestState != "" && rs.continues(ctx, p, name, arguments, o.RequestState) {
		return true, nil
	}
	if rs.approvals.apiID == "" && rs.approvals.api != nil {
		rs.warnOnce("approvals-api", "a tool call needs a person's approval, but no API id is configured (Approvals.APIID); it is refused approval_unavailable")
		return false, unavailable("no API id is configured (Approvals.APIID)", gated, ResourceTypeAPI, "", name)
	}

	call := ToolCall{Name: name, Title: rs.toolTitle(ctx, name), Arguments: arguments}
	details := approval.Context{RequestID: o.RequestID}
	if arguments != nil {
		digested := arguments
		if rs.approvals.details != nil {
			var err error
			if digested, err = rs.approvals.details(ctx, call); err != nil {
				return false, fmt.Errorf("the details of a call to %s: %w", name, err)
			}
		}
		digest, err := approval.DigestJSON(digested)
		if err != nil {
			// Duplicate member names, say: details read two ways must not
			// bind one approval.
			return false, rs.insufficientPermission(fmt.Sprintf("the arguments of the call to the tool %q cannot be digested: %v", name, err))
		}
		details.DetailsDigest = digest
	}
	if summarize := rs.approvals.summaries[name]; summarize != nil {
		details.Summary = summarize(ctx, call)
	}
	if details.Summary == "" {
		details.Summary = "Call " + call.Title
	}

	ok, err := rs.actionCheck(ctx, p, gated, ResourceTypeAPI, rs.approvals.apiID, name, details)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, rs.insufficientPermission(fmt.Sprintf("Pontive refused the call to the tool %q", name))
	}
	return true, nil
}

func (rs *ResourceServer) warnOnce(key, msg string) {
	if _, seen := rs.warnedApprovals.LoadOrStore(key, true); !seen {
		rs.logger.Warn(warnPrefix+msg, "resource", rs.resource)
	}
}

// writeToolError answers one tools/call with an MCP tool error result
// (pontive-spec 51 §7.2): HTTP 200 and a JSON-RPC result whose text names the
// approval URL, which an agent can show its user, rather than an HTTP refusal
// an MCP client would take for an authorization failure.
func writeToolError(w http.ResponseWriter, id json.RawMessage, e *approval.RequiredError) {
	result := map[string]any{
		"content": []map[string]string{{"type": "text", "text": e.ToolResultText()}},
		"isError": true,
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}
