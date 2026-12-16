package decisions

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/pontivehq/pontive-go/approval"
	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourceserver"
)

// The halves of a decision, an [UnavailableError]'s Half.
const (
	HalfAuthorization = "authorization"
	HalfEntitlement   = "entitlement"
)

// Sentinels for errors.Is.
var (
	// ErrAuthorizationUnavailable matches an *UnavailableError of the
	// authorization half: identity did not answer, and billing was not
	// asked. It fails closed.
	ErrAuthorizationUnavailable = errors.New("decisions: " + codeAuthorizationUnavailable)
	// ErrEntitlementUnavailable matches an *UnavailableError of the
	// entitlement half: billing did not answer after authorization did, and
	// the feature's on_unavailable did not let the call through.
	ErrEntitlementUnavailable = errors.New("decisions: " + codeEntitlementUnavailable)
)

// AuthorizationRefusedError is a decision refused by authorization
// (refused_by authorization, pontive-spec 56 §5.3). Billing was not asked.
type AuthorizationRefusedError struct {
	// Reason is management.ReasonNotPermitted, ReasonDelegationInactive or
	// ReasonOutsideOrganization.
	Reason string
	// RefusedSide is, for not_permitted on a delegated principal, the side
	// that refused: subject, actor or both; "" otherwise.
	RefusedSide string
	// Permission and Resource are what was decided.
	Permission string
	Resource   Resource
	// Decision is the route's answer. Its Explanation, when asked for, is
	// for your logs: never send it to the caller.
	Decision *Decision
}

func (e *AuthorizationRefusedError) Error() string {
	msg := fmt.Sprintf("decisions: %s on %s %s was refused by authorization: %s", e.Permission, e.Resource.Type, e.Resource.ID, e.Reason)
	if e.RefusedSide != "" {
		msg += ", by the " + e.RefusedSide + " side"
	}
	return msg
}

// WriteResponse answers an HTTP request with the refusal, as the resource
// server's middleware answers a permission the token lacks: 403
// insufficient_permission, naming the reason.
func (e *AuthorizationRefusedError) WriteResponse(w http.ResponseWriter) {
	(&resourceserver.BearerError{
		Status:          http.StatusForbidden,
		Code:            resourceserver.CodeInsufficientPermission,
		WWWAuthenticate: `Bearer error="insufficient_permission"`,
		Description:     fmt.Sprintf("the caller may not %s on this %s (%s)", e.Permission, e.Resource.Type, e.Reason),
	}).WriteResponse(w)
}

// ToolResultText is the text of an MCP tool error result for the refusal.
func (e *AuthorizationRefusedError) ToolResultText() string {
	switch e.Reason {
	case management.ReasonDelegationInactive:
		return "This call was refused: the agent's delegation is no longer active (delegation_inactive)."
	case management.ReasonOutsideOrganization:
		return "This call was refused: the object is outside the organization the token is bounded to (outside_organization)."
	}
	return fmt.Sprintf("This call was refused: the caller may not %s on this %s (%s).", e.Permission, e.Resource.Type, e.Reason)
}

// ApprovalRequiredError is a decision refused for approval (refused_by
// approval, pontive-spec 51 §7.1): a person must approve first, or the
// approval was denied or expired, or none could be asked for. It is the
// approval package's RequiredError, with the decision: errors.Is with
// approval.ErrRequired and the other sentinels tells the reason, errors.As
// finds the *approval.RequiredError too, and WriteResponse answers 403 with
// the approval URL.
type ApprovalRequiredError struct {
	*approval.RequiredError
	// Decision is the route's answer.
	Decision *Decision
}

// Unwrap is the approval package's RequiredError.
func (e *ApprovalRequiredError) Unwrap() error { return e.RequiredError }

// EntitlementRefusedError is a decision refused by its entitlement half
// (refused_by entitlement, pontive-spec 39): not_entitled,
// allowance_exhausted, balance_exhausted, access_restricted, budget_reached
// or actor_limit_reached. Nothing was consumed or held, and no approval was
// asked for.
type EntitlementRefusedError struct {
	// Reason is the entitlement's reason, one of management's Reason*
	// constants.
	Reason string
	// Feature is the feature refused: the consume's, or the hold's refusing
	// line's.
	Feature string
	// Limit is the answer's limit as it came: the actor limit that refused
	// on actor_limit_reached, the metered feature's otherwise; read it with
	// ActorLimitReached and MeteredLimit.
	Limit json.RawMessage
	// Decision is the route's answer.
	Decision *Decision
}

func (e *EntitlementRefusedError) Error() string {
	return fmt.Sprintf("decisions: %s was refused by the entitlement: %s", e.Feature, e.Reason)
}

// ActorLimitReached is the actor limit that refused, on
// actor_limit_reached; nil otherwise.
func (e *EntitlementRefusedError) ActorLimitReached() *management.ActorLimitReached {
	r := management.CheckEntitlementResponse{Reason: &e.Reason, Limit: e.Limit}
	return r.ActorLimitReached()
}

// MeteredLimit is the metered feature's limit as read, when the reason is
// not an actor limit's; nil for a feature that is not metered.
func (e *EntitlementRefusedError) MeteredLimit() *management.MeteredEntitlement {
	r := management.CheckEntitlementResponse{Reason: &e.Reason, Limit: e.Limit}
	return r.MeteredLimit()
}

// WriteResponse answers an HTTP request with the refusal: 402, {"error":
// {"code": the reason, "message", "limit"}} (pontive-spec 56 §6.1).
func (e *EntitlementRefusedError) WriteResponse(w http.ResponseWriter) {
	body := map[string]any{"code": e.Reason, "message": e.ToolResultText()}
	if !isNull(e.Limit) {
		body["limit"] = e.Limit
	}
	writeJSON(w, http.StatusPaymentRequired, map[string]any{"error": body})
}

// ToolResultText is the text of an MCP tool error result for the refusal,
// naming the reason and the limit, never the explanation: "The agent's
// customer limit is reached: 496 of 500 ai_credits."
func (e *EntitlementRefusedError) ToolResultText() string {
	if l := e.ActorLimitReached(); l != nil {
		who := "actor"
		switch {
		case l.Target == nil:
		case l.Target.ActorType != nil:
			who = *l.Target.ActorType
		case l.Target.Type == "third_party_clients":
			who = "third-party client"
		}
		msg := fmt.Sprintf("This call was refused: the %s limit for this %s is reached", l.Source, who)
		if l.Used != nil {
			msg += fmt.Sprintf(": %s of %s %s", *l.Used, l.Allowance, e.Feature)
		}
		return msg + " (actor_limit_reached)."
	}
	if l := e.MeteredLimit(); l != nil && l.Allowance != "" && l.Used != "" {
		return fmt.Sprintf("This call was refused: %s of %s %s are used (%s).", l.Used, l.Allowance, e.Feature, e.Reason)
	}
	return fmt.Sprintf("This call was refused for %s (%s).", e.Feature, e.Reason)
}

// UnavailableError is a decision a half of which did not answer
// (pontive-spec 56 §5.8): authorization, which fails closed; or billing,
// after authorization allowed, where the feature's on_unavailable, as this
// process last saw it for the Customer, is deny or was never seen.
type UnavailableError struct {
	// Half is HalfAuthorization or HalfEntitlement.
	Half string
	// Feature is, for the entitlement half, the feature that refused.
	Feature string
	// OnUnavailable is that feature's on_unavailable as last seen: deny, or
	// "" when this process has not seen it for the Customer.
	OnUnavailable string
	// Authorization is, for the entitlement half, the authorization half as
	// the route reported it.
	Authorization *management.DecisionAuthorization
	// Err is the route's answer, a *management.APIError.
	Err error
}

func (e *UnavailableError) Error() string {
	if e.Half == HalfAuthorization {
		return fmt.Sprintf("decisions: authorization did not answer: %v", e.Err)
	}
	why := "billing did not answer"
	switch {
	case e.Authorization != nil && !e.Authorization.Allowed:
		why += " before the authorization was settled"
	case e.OnUnavailable != "":
		why += fmt.Sprintf(", and %s's on_unavailable is %s", e.Feature, e.OnUnavailable)
	case e.Feature != "":
		why += fmt.Sprintf(", and %s's on_unavailable was never seen", e.Feature)
	}
	return fmt.Sprintf("decisions: %s: %v", why, e.Err)
}

func (e *UnavailableError) Unwrap() error { return e.Err }

// Is matches ErrAuthorizationUnavailable or ErrEntitlementUnavailable.
func (e *UnavailableError) Is(target error) bool {
	return (target == ErrAuthorizationUnavailable && e.Half == HalfAuthorization) ||
		(target == ErrEntitlementUnavailable && e.Half == HalfEntitlement)
}

// WriteResponse answers 503, with the half's code.
func (e *UnavailableError) WriteResponse(w http.ResponseWriter) {
	code := codeEntitlementUnavailable
	if e.Half == HalfAuthorization {
		code = codeAuthorizationUnavailable
	}
	writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": map[string]any{"code": code, "message": e.ToolResultText()}})
}

// ToolResultText is the text of an MCP tool error result for it.
func (e *UnavailableError) ToolResultText() string {
	if e.Half == HalfAuthorization {
		return "This call could not be authorized right now (authorization_unavailable). It was not made."
	}
	return "This call could not be paid for right now (entitlement_unavailable). It was not made."
}

// WriteError answers an HTTP request with a decision's error: each refusal
// as its WriteResponse does, a token without a scope 403
// insufficient_scope, consume_busy still busy after the retries 429 with
// Retry-After, no Customer 402 customer_unresolved, and anything else 500,
// for your logs. It never writes the explanation.
func WriteError(w http.ResponseWriter, err error) {
	var (
		bearer  *resourceserver.BearerError
		appr    *approval.RequiredError
		authz   *AuthorizationRefusedError
		ent     *EntitlementRefusedError
		unavail *UnavailableError
		apiErr  *management.APIError
	)
	switch {
	case errors.As(err, &bearer):
		bearer.WriteResponse(w)
	case errors.As(err, &appr):
		appr.WriteResponse(w)
	case errors.As(err, &authz):
		authz.WriteResponse(w)
	case errors.As(err, &ent):
		ent.WriteResponse(w)
	case errors.As(err, &unavail):
		unavail.WriteResponse(w)
	case errors.Is(err, ErrCustomerUnresolved):
		writeJSON(w, http.StatusPaymentRequired, map[string]any{"error": map[string]any{
			"code": codeCustomerUnresolved, "message": "No billing account pays for this caller.",
		}})
	case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusTooManyRequests:
		if d, ok := apiErr.RetryAfter(); ok {
			w.Header().Set("Retry-After", strconv.Itoa(int((d+time.Second-1)/time.Second)))
		}
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": map[string]any{"code": apiErr.Code, "message": "Busy, try again with the same request."}})
	case errors.As(err, &apiErr) && apiErr.Code == codeInvalidToken:
		(&resourceserver.BearerError{
			Status:          http.StatusUnauthorized,
			Code:            resourceserver.CodeInvalidToken,
			WWWAuthenticate: `Bearer error="invalid_token"`,
			Description:     "Pontive did not accept the token",
		}).WriteResponse(w)
	default:
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"code": "internal_error", "message": "The call could not be decided."}})
	}
}

// ToolResultText is the text of an MCP tool error result for a decision's
// error, as WriteError answers it, never with the explanation.
func ToolResultText(err error) string {
	var (
		bearer  *resourceserver.BearerError
		appr    *approval.RequiredError
		authz   *AuthorizationRefusedError
		ent     *EntitlementRefusedError
		unavail *UnavailableError
		apiErr  *management.APIError
	)
	switch {
	case errors.As(err, &bearer):
		return bearer.Description
	case errors.As(err, &appr):
		return appr.ToolResultText()
	case errors.As(err, &authz):
		return authz.ToolResultText()
	case errors.As(err, &ent):
		return ent.ToolResultText()
	case errors.As(err, &unavail):
		return unavail.ToolResultText()
	case errors.Is(err, ErrCustomerUnresolved):
		return "This call was refused: no billing account pays for this caller (customer_unresolved)."
	case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusTooManyRequests:
		return fmt.Sprintf("This call was not made: Pontive is busy (%s). Make the same call again shortly.", apiErr.Code)
	}
	return "This call could not be decided, and was not made."
}

// refusal is the error of a decision that was not allowed, or nil.
func refusal(d *management.Decision, permission string, resource Resource, feature string) error {
	if d.Allowed {
		return nil
	}
	decision := &Decision{Decision: d}
	reason := deref(d.Reason)
	switch deref(d.RefusedBy) {
	case management.RefusedByApproval:
		return &ApprovalRequiredError{RequiredError: approvalError(d, reason, permission, resource), Decision: decision}
	case management.RefusedByEntitlement:
		e := &EntitlementRefusedError{Reason: reason, Feature: feature, Decision: decision}
		switch {
		case d.EntitlementConsumption() != nil:
			e.Limit = d.EntitlementConsumption().Limit
		case d.EntitlementHold() != nil:
			h := d.EntitlementHold()
			e.Limit = h.Limit
			if h.Feature != nil {
				e.Feature = *h.Feature
			}
		case d.EntitlementCheck() != nil:
			e.Limit = d.EntitlementCheck().Limit
		}
		return e
	default:
		e := &AuthorizationRefusedError{Reason: reason, Permission: permission, Resource: resource, Decision: decision}
		if d.Authorization != nil {
			e.RefusedSide = deref(d.Authorization.RefusedSide)
		}
		if e.Reason == "" {
			e.Reason = management.ReasonNotPermitted
		}
		return e
	}
}

// approvalError is an approval refusal as the approval package's.
func approvalError(d *management.Decision, reason, permission string, resource Resource) *approval.RequiredError {
	e := &approval.RequiredError{Reason: reason, Action: permission, ResourceType: resource.Type, ResourceID: resource.ID}
	a := d.Authorization
	if a == nil {
		return e
	}
	if r := a.ApprovalRequest; r != nil && (r.ID != "" || r.URL != "") {
		e.Request = &approval.Request{ID: r.ID, Status: r.Status, URL: r.URL, RetryAfter: time.Duration(r.RetryAfter) * time.Second}
		if t, err := time.Parse(time.RFC3339, r.ExpiresAt); err == nil {
			e.Request.ExpiresAt = t
		}
		e.RetryAfter = e.Request.RetryAfter
	}
	if e.RetryAfter == 0 && a.RetryAfter != nil && *a.RetryAfter > 0 {
		e.RetryAfter = time.Duration(*a.RetryAfter) * time.Second
	}
	return e
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func isNull(raw json.RawMessage) bool {
	for _, b := range raw {
		switch b {
		case ' ', '\t', '\n', '\r':
			continue
		case 'n':
			return true
		}
		return false
	}
	return true
}
