package transactions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/approval"
	"github.com/pontivehq/pontive-go/internal/respond"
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
	ErrAuthorizationUnavailable = errors.New("transactions: " + codeAuthorizationUnavailable)
	// ErrEntitlementUnavailable matches an *UnavailableError of the
	// entitlement half: billing did not answer after authorization did, and
	// the feature's on_unavailable did not let the call through.
	ErrEntitlementUnavailable = errors.New("transactions: " + codeEntitlementUnavailable)
	// ErrIdempotencyKeyReused matches a decision whose transaction id was
	// first decided for another call, by its call_digest, or for another
	// Customer or attribution (422 idempotency_key_reused, pontive-spec 56
	// §5.5). It is the management package's sentinel, and the error a
	// *management.APIError. Nothing was consumed or held: the call must not
	// run, and a new call needs a new transaction id. [WriteError] answers it
	// 422 with the code.
	ErrIdempotencyKeyReused = management.ErrIdempotencyKeyReused
	// ErrIdempotencyKeyExhausted matches a decision replaying a transaction
	// id more than 24 hours after its first decision, or past its third
	// replay (422 idempotency_key_exhausted, pontive-spec 56 §5.5), as
	// ErrIdempotencyKeyReused does.
	ErrIdempotencyKeyExhausted = management.ErrIdempotencyKeyExhausted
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
	msg := fmt.Sprintf("transactions: %s on %s %s was refused by authorization: %s", e.Permission, e.Resource.Type, e.Resource.ID, e.Reason)
	if e.RefusedSide != "" {
		msg += ", by the " + e.RefusedSide + " side"
	}
	return msg
}

// Response is the refusal's answer, as data, as the resource server's
// middleware answers a permission the token lacks: 403
// insufficient_permission, naming the reason.
func (e *AuthorizationRefusedError) Response() *pontive.Response {
	return (&resourceserver.BearerError{
		Status:          http.StatusForbidden,
		Code:            resourceserver.CodeInsufficientPermission,
		WWWAuthenticate: `Bearer error="insufficient_permission"`,
		Description:     e.why(),
	}).Response()
}

// WriteResponse answers an HTTP request with the refusal's Response.
func (e *AuthorizationRefusedError) WriteResponse(w http.ResponseWriter) {
	e.Response().Write(w)
}

// ToolResultText is the text of an MCP tool error result for the refusal
// of a call to tool: `The tool "pay_invoice" was not run: the agent does
// not hold the permission.`
func (e *AuthorizationRefusedError) ToolResultText(tool string) string {
	return notRun(tool, e.why())
}

// why is the refusal in words, the same in every Pontive server SDK.
func (e *AuthorizationRefusedError) why() string {
	switch e.Reason {
	case management.ReasonNotPermitted:
		switch e.RefusedSide {
		case "subject":
			return "the user does not hold the permission"
		case "actor":
			return "the agent does not hold the permission"
		case "both":
			return "neither the user nor the agent holds the permission"
		}
		return "the caller does not hold the permission"
	case management.ReasonDelegationInactive:
		return "the user's delegation to the agent is no longer active"
	case management.ReasonOutsideOrganization:
		return "the resource is outside the token's organization"
	}
	return "refused (" + e.Reason + ")"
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
	return fmt.Sprintf("transactions: %s was refused by the entitlement: %s", e.Feature, e.Reason)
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

// Response is the refusal's answer, as data: 402, {"error": {"code": the
// reason, "message", "limit"}}, the limit null when the answer named none
// (pontive-spec 56 §6.1).
func (e *EntitlementRefusedError) Response() *pontive.Response {
	limit := e.Limit
	if isNull(limit) {
		limit = json.RawMessage("null")
	}
	return respond.JSON(http.StatusPaymentRequired, map[string]any{"error": map[string]any{"code": e.Reason, "message": e.why(), "limit": limit}})
}

// WriteResponse answers an HTTP request with the refusal's Response.
func (e *EntitlementRefusedError) WriteResponse(w http.ResponseWriter) {
	e.Response().Write(w)
}

// ToolResultText is the text of an MCP tool error result for the refusal
// of a call to tool, naming the reason and the limit, never the
// explanation: `The tool "pay_invoice" was not run: limit reached for this
// agent (496 of 500 ai_credits).`
func (e *EntitlementRefusedError) ToolResultText(tool string) string {
	return notRun(tool, e.why())
}

// why is the refusal in words, the same in every Pontive server SDK.
func (e *EntitlementRefusedError) why() string {
	switch e.Reason {
	case management.ReasonActorLimitReached:
		l := e.ActorLimitReached()
		if l == nil {
			break
		}
		who := "actor"
		switch {
		case l.Target == nil:
		case l.Target.ActorType != nil && *l.Target.ActorType != "":
			who = strings.ReplaceAll(*l.Target.ActorType, "_", " ")
		case l.Target.Type == "third_party_clients":
			who = "third-party client"
		}
		unit := e.Feature
		if m := l.Measure; m != nil {
			switch {
			case m.Feature != nil && *m.Feature != "":
				unit = *m.Feature
			case m.PricingUnit != nil && *m.PricingUnit != "":
				unit = *m.PricingUnit
			}
		}
		used := "?"
		if l.Used != nil {
			used = *l.Used
		}
		return fmt.Sprintf("limit reached for this %s (%s of %s %s)", who, used, l.Allowance, unit)
	case management.ReasonAllowanceExhausted:
		if l := e.MeteredLimit(); l != nil && l.Allowance != "" && l.Used != "" {
			return fmt.Sprintf("allowance used up (%s of %s %s)", l.Used, l.Allowance, e.Feature)
		}
		return "allowance used up for " + e.Feature
	case management.ReasonBalanceExhausted:
		return "the balance for " + e.Feature + " is used up"
	case management.ReasonBudgetReached:
		return "the budget for " + e.Feature + " is reached"
	case management.ReasonNotEntitled:
		return "the plan does not include " + e.Feature
	case management.ReasonAccessRestricted:
		return "access to " + e.Feature + " is restricted"
	}
	return "refused (" + e.Reason + ")"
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
		return fmt.Sprintf("transactions: authorization did not answer: %v", e.Err)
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
	return fmt.Sprintf("transactions: %s: %v", why, e.Err)
}

func (e *UnavailableError) Unwrap() error { return e.Err }

// Is matches ErrAuthorizationUnavailable or ErrEntitlementUnavailable.
func (e *UnavailableError) Is(target error) bool {
	return (target == ErrAuthorizationUnavailable && e.Half == HalfAuthorization) ||
		(target == ErrEntitlementUnavailable && e.Half == HalfEntitlement)
}

// Response is the answer, as data: 503, with the half's code.
func (e *UnavailableError) Response() *pontive.Response {
	return respond.JSON(http.StatusServiceUnavailable, map[string]any{"error": map[string]any{"code": e.code(), "message": e.why()}})
}

// WriteResponse answers an HTTP request with the Response.
func (e *UnavailableError) WriteResponse(w http.ResponseWriter) {
	e.Response().Write(w)
}

// ToolResultText is the text of an MCP tool error result for a call to
// tool it stopped.
func (e *UnavailableError) ToolResultText(tool string) string {
	return notRun(tool, e.why())
}

func (e *UnavailableError) code() string {
	if e.Half == HalfAuthorization {
		return codeAuthorizationUnavailable
	}
	return codeEntitlementUnavailable
}

func (e *UnavailableError) why() string {
	if e.Half == HalfAuthorization {
		return "Pontive could not authorize it right now (" + e.code() + ")"
	}
	return "Pontive could not reach billing to pay for it (" + e.code() + ")"
}

// CallerError is a call that cannot be decided as sent, for a reason its
// caller can fix: Message says what to change, in words written for the
// caller, and Err, when set, what was found, for the log. errors.Is with
// ErrInvalidRequest matches it.
//
// The SDK returns one only where the caller's own values are at fault: a
// transaction id the decision route would refuse, an idempotency_key
// argument named twice or not 1 to 128 printable ASCII characters, a query
// or arguments that do not decode, and arguments or approval details RFC
// 8785 cannot canonicalize. Any other ErrInvalidRequest, such as a request
// without a Permission or a Call without a Name, is the server's own to
// fix. A build function of ConsumeMiddleware, HoldMiddleware or
// resourceserver/mcpsdk's ToolTransactions, or a gateway building its own
// decisions, returns one to tell its caller what to change:
//
//	return transactions.ConsumeRequest{}, &transactions.CallerError{Message: "call again with an invoice_id argument"}
//
// Every writer answers it alike, as its Message says: ErrorResponse,
// GatewayErrorResponse and the middleware 400 invalid_request with Message
// as the message, and ToolResultText, GatewayToolResultText and
// ToolTransactions `The tool "pay_invoice" was not run: it could not be
// decided: {Message}.`. No answer carries Err's text, nor any other
// error's, which may quote what the caller sent or name the server's code.
type CallerError struct {
	// Message is what the caller is told: a clause, lowercase and with no
	// final period, as the SDK's refusals word theirs, naming what to
	// change: "the call's query string does not decode". Write it yourself,
	// never from an error's text or a value the caller sent. Empty, the
	// answer is invalid_request's own words, "The call could not be decided
	// as sent.".
	Message string
	// Err is what was found wrong, for the log: Error carries its text, and
	// Unwrap returns it. nil when Message says it all.
	Err error
}

// Error is Message and, for logs, Err's text.
func (e *CallerError) Error() string {
	msg := ErrInvalidRequest.Error()
	if e.Message != "" {
		msg += ": " + e.Message
	}
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

// Unwrap is Err.
func (e *CallerError) Unwrap() error { return e.Err }

// Is matches ErrInvalidRequest.
func (e *CallerError) Is(target error) bool { return target == ErrInvalidRequest }

// The words of each *CallerError the SDK returns, each written once and
// never with a value the caller sent: what cannot be decided, and where the
// caller can say, what to send instead.
const (
	// callerQuery is a route's query that does not decode.
	callerQuery = "the call's query string does not decode"
	// callerArguments are a call's arguments, as received, that are not
	// JSON.
	callerArguments = "the call's arguments do not decode"
	// callerArgumentsCanonical are a call's arguments RFC 8785 refuses.
	callerArgumentsCanonical = "the call's arguments cannot be canonicalized: " + uncanonical
	// callerDetails are an approval's details, as received, that are not
	// JSON.
	callerDetails = "the call's details do not decode"
	// callerDetailsCanonical are an approval's details RFC 8785 refuses.
	callerDetailsCanonical = "the call's details cannot be canonicalized: " + uncanonical
	// uncanonical is what RFC 8785 refuses in a document that decodes.
	uncanonical = "a member is named twice, a number is out of range, or a string is not UTF-8"
	// callerTransactionID is a transaction id the decision route would
	// refuse, wherever the server read it from.
	callerTransactionID = "the call's transaction id is not " + transactionIDForm
	// callerIdempotencyKey is a tool call's transaction id the decision
	// route would refuse, read from its idempotency_key argument or made
	// from its session: one the caller fixes with a key of its own. Pontive
	// Tollgate's words, which it answered before the SDK did.
	callerIdempotencyKey = "the call's transaction id is invalid; call again with an " + IdempotencyKeyArgument + " argument of " + transactionIDForm
	// callerIdempotencyKeyTwice are a tool call's arguments that name
	// idempotency_key twice.
	callerIdempotencyKeyTwice = "the call's arguments name " + IdempotencyKeyArgument + " twice; call again with it once"
	// transactionIDForm is what the decision route takes as a transaction
	// id.
	transactionIDForm = "1 to 128 printable ASCII characters"
)

// InsufficientScopeError is a request whose Scopes the verified token was
// not granted (pontive-spec 56 D7): nothing was asked. It is a
// *resourceserver.BearerError, 403 insufficient_scope with the challenge
// naming the scopes the call needs, which errors.As finds too.
type InsufficientScopeError struct {
	*resourceserver.BearerError
	// Missing are the request's scopes the token lacks.
	Missing []string
}

// Unwrap is the bearer error.
func (e *InsufficientScopeError) Unwrap() error { return e.BearerError }

// ToolResultText is the text of an MCP tool error result for a call to
// tool it stopped.
func (e *InsufficientScopeError) ToolResultText(tool string) string {
	return notRun(tool, e.why())
}

func (e *InsufficientScopeError) why() string {
	return "the token was not granted " + strings.Join(e.Missing, ", ")
}

// WriteError answers an HTTP request with a decision's error: ErrorResponse,
// written.
func WriteError(w http.ResponseWriter, err error) {
	ErrorResponse(err).Write(w)
}

// ErrorResponse is the answer to an HTTP request for a decision's error, as
// data, for a caller that has no http.ResponseWriter to write it to: each
// refusal as its Response, a token without a scope 403 insufficient_scope,
// no transaction id 400 transaction_id_required, a *CallerError 400
// invalid_request with its Message, a transaction id that cannot be
// replayed 422 idempotency_key_reused or idempotency_key_exhausted,
// consume_busy still busy after the retries 429 with Retry-After, a token
// Pontive did not accept 401 invalid_token, no Customer 422
// customer_unresolved as the API answers it, and anything else 500, for
// your logs, with no error's text. It never carries the explanation.
// An MCP tool call is answered with ToolResultText's words instead
// (resourceserver.ToolErrorResponse). A gateway answers with
// GatewayErrorResponse.
func ErrorResponse(err error) *pontive.Response {
	if r := refusalResponse(err); r != nil {
		return r
	}
	return internalError()
}

// GatewayErrorResponse is ErrorResponse for a gateway: a server that
// decides calls for an upstream it fronts, from the call alone, such as
// Pontive Tollgate. Every refusal is answered as ErrorResponse answers it,
// byte for byte, a *CallerError among them: 400 invalid_request with its
// Message, which says what the caller is to change. Two errors
// ErrorResponse answers 500 are answered for whose they are instead:
//   - any other ErrInvalidRequest is 400 invalid_request, "The call could
//     not be decided as sent.": the gateway built the decision from the
//     call, so a call the API would refuse is not the gateway's to run, as
//     the middleware answers a request it cannot build. The answer never
//     carries err's text, which names the SDK's packages and what the
//     caller cannot act on: log err to say what was wrong;
//   - an error that says no answer came is 503 authorization_unavailable,
//     as an *UnavailableError of the authorization half: the network
//     failed or the context ended before Pontive answered, or the API
//     failed, 5xx, or refused the gateway's key, 401 or 403. The upstream
//     did not fail, and the call was not decided.
//
// Anything else, such as a request Pontive refused as malformed, is 500,
// as ErrorResponse answers it. ErrorResponse stays the answer of a server
// that builds its own decisions, where an ErrInvalidRequest that is not a
// *CallerError is its own bug.
// An MCP tool call is answered with GatewayToolResultText's words.
func GatewayErrorResponse(err error) *pontive.Response {
	if r := refusalResponse(err); r != nil {
		return r
	}
	switch {
	case errors.Is(err, ErrInvalidRequest):
		return invalidRequest(nil)
	case unanswered(err):
		return (&UnavailableError{Half: HalfAuthorization, Err: err}).Response()
	}
	return internalError()
}

// unanswered is an error that says Pontive gave no answer: the network
// failed or the context ended before one came, or the API failed, 5xx, or
// refused the credential, 401 or 403.
func unanswered(err error) bool {
	var apiErr *management.APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode >= http.StatusInternalServerError ||
			apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusForbidden
	}
	var (
		connErr *management.ConnectionError
		netErr  net.Error
	)
	return errors.As(err, &connErr) || errors.As(err, &netErr) ||
		errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
}

// internalError is the 500 of an error that is no refusal.
func internalError() *pontive.Response {
	return respond.JSON(http.StatusInternalServerError, map[string]any{"error": map[string]any{"code": "internal_error", "message": "The call could not be decided."}})
}

// invalidRequest is the 400 of a call that cannot be decided as sent: a
// caller error's Message, or for any other error, or nil, the same words
// whatever made it so. No error's own text is ever the caller's: it is for
// the server's log.
func invalidRequest(caller *CallerError) *pontive.Response {
	msg := invalidRequestMessage
	if caller != nil && caller.Message != "" {
		msg = caller.Message
	}
	return respond.JSON(http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_request", "message": msg}})
}

// invalidRequestWhy is a tool error's words for a call that cannot be
// decided as sent: a caller error's Message, or for any other error, or
// nil, the same words whatever made it so.
func invalidRequestWhy(caller *CallerError) string {
	if caller != nil && caller.Message != "" {
		return "it could not be decided: " + caller.Message
	}
	return invalidRequestGeneric
}

// callerError is the *CallerError err holds, or nil.
func callerError(err error) *CallerError {
	var caller *CallerError
	if errors.As(err, &caller) {
		return caller
	}
	return nil
}

// invalidRequestMessage is invalid_request's message for an error that is
// not a *CallerError, and invalidRequestGeneric the tool error's words for
// it.
const (
	invalidRequestMessage = "The call could not be decided as sent."
	invalidRequestGeneric = "it could not be decided as sent"
)

// refusalResponse is ErrorResponse's answer to each error it names; nil for
// any other.
func refusalResponse(err error) *pontive.Response {
	var (
		bearer  *resourceserver.BearerError
		caller  *CallerError
		appr    *approval.RequiredError
		authz   *AuthorizationRefusedError
		ent     *EntitlementRefusedError
		unavail *UnavailableError
		apiErr  *management.APIError
	)
	switch {
	case errors.As(err, &bearer):
		return bearer.Response()
	case errors.Is(err, ErrTransactionIDRequired):
		return respond.JSON(http.StatusBadRequest, map[string]any{"error": map[string]any{
			"code": codeTransactionIDRequired, "message": "The call needs a transaction id, the same on every retry of it.",
		}})
	case errors.As(err, &caller):
		return invalidRequest(caller)
	case errors.As(err, &appr):
		return appr.Response()
	case errors.As(err, &authz):
		return authz.Response()
	case errors.As(err, &ent):
		return ent.Response()
	case errors.As(err, &unavail):
		return unavail.Response()
	case errors.Is(err, ErrCustomerUnresolved):
		return respond.JSON(http.StatusUnprocessableEntity, map[string]any{"error": map[string]any{
			"code": codeCustomerUnresolved, "message": "No billing account pays for this caller.",
		}})
	case errors.Is(err, ErrIdempotencyKeyReused):
		return respond.JSON(http.StatusUnprocessableEntity, map[string]any{"error": map[string]any{
			"code": management.CodeIdempotencyKeyReused, "message": "This idempotency key was already used for a different call. Send the call again with a new key.",
		}})
	case errors.Is(err, ErrIdempotencyKeyExhausted):
		return respond.JSON(http.StatusUnprocessableEntity, map[string]any{"error": map[string]any{
			"code": management.CodeIdempotencyKeyExhausted, "message": "This idempotency key can no longer be replayed. Send the call again with a new key.",
		}})
	case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusTooManyRequests:
		r := respond.JSON(http.StatusTooManyRequests, map[string]any{"error": map[string]any{"code": apiErr.Code, "message": "Busy, try again with the same request."}})
		if d, ok := apiErr.RetryAfter(); ok {
			r.Header.Set("Retry-After", strconv.Itoa(int((d+time.Second-1)/time.Second)))
		}
		return r
	case errors.As(err, &apiErr) && apiErr.Code == codeInvalidToken:
		return (&resourceserver.BearerError{
			Status:          http.StatusUnauthorized,
			Code:            resourceserver.CodeInvalidToken,
			WWWAuthenticate: `Bearer error="invalid_token"`,
			Description:     "Pontive did not accept the token",
		}).Response()
	}
	return nil
}

// ToolResultText is the text of an MCP tool error result for a decision's
// error that stopped a call to tool, never with the explanation: `The tool
// "pay_invoice" was not run: …`, the same words in every Pontive server SDK.
// An approval's is the approval package's, naming the approval page. A
// transaction id that cannot be replayed says the call needs a new key, a
// call with no transaction id asks for an idempotency_key argument, and a
// *CallerError is `The tool "pay_invoice" was not run: it could not be
// decided: {Message}.`. Anything else is `… it could not be decided.`, with
// no error's text.
func ToolResultText(tool string, err error) string {
	if text, ok := refusalText(tool, err); ok {
		return text
	}
	return notRun(tool, "it could not be decided")
}

// GatewayToolResultText is ToolResultText for a gateway, as
// GatewayErrorResponse is ErrorResponse's: every refusal in the same words,
// a *CallerError's Message among them, any other ErrInvalidRequest as `The
// tool "pay_invoice" was not run: it could not be decided as sent.`, never
// with err's text, and an error that says no answer came as
// authorization_unavailable's words.
func GatewayToolResultText(tool string, err error) string {
	if text, ok := refusalText(tool, err); ok {
		return text
	}
	switch {
	case errors.Is(err, ErrInvalidRequest):
		return notRun(tool, invalidRequestWhy(nil))
	case unanswered(err):
		return (&UnavailableError{Half: HalfAuthorization, Err: err}).ToolResultText(tool)
	}
	return notRun(tool, "it could not be decided")
}

// refusalText is ToolResultText's words for each error it names; false for
// any other.
func refusalText(tool string, err error) (string, bool) {
	var (
		scope   *InsufficientScopeError
		bearer  *resourceserver.BearerError
		caller  *CallerError
		appr    *approval.RequiredError
		authz   *AuthorizationRefusedError
		ent     *EntitlementRefusedError
		unavail *UnavailableError
		apiErr  *management.APIError
	)
	switch {
	case errors.As(err, &scope):
		return scope.ToolResultText(tool), true
	case errors.As(err, &bearer):
		return notRun(tool, bearer.Description), true
	case errors.As(err, &appr):
		return appr.ToolResultText(), true
	case errors.As(err, &authz):
		return authz.ToolResultText(tool), true
	case errors.As(err, &ent):
		return ent.ToolResultText(tool), true
	case errors.As(err, &unavail):
		return unavail.ToolResultText(tool), true
	case errors.Is(err, ErrTransactionIDRequired):
		return notRun(tool, "it has no transaction id ("+codeTransactionIDRequired+"); call again with an "+IdempotencyKeyArgument+" argument"), true
	case errors.As(err, &caller):
		return notRun(tool, invalidRequestWhy(caller)), true
	case errors.Is(err, ErrIdempotencyKeyReused):
		return notRun(tool, "its idempotency key was already used for a different call ("+management.CodeIdempotencyKeyReused+"); call again with a new key"), true
	case errors.Is(err, ErrIdempotencyKeyExhausted):
		return notRun(tool, "its idempotency key can no longer be replayed ("+management.CodeIdempotencyKeyExhausted+"); call again with a new key"), true
	case errors.Is(err, ErrCustomerUnresolved):
		return notRun(tool, "no billing account pays for this caller ("+codeCustomerUnresolved+")"), true
	case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusTooManyRequests:
		return notRun(tool, "Pontive is busy ("+apiErr.Code+"); make the same call again shortly"), true
	case errors.As(err, &apiErr) && apiErr.Code == codeInvalidToken:
		return notRun(tool, "Pontive did not accept the token ("+codeInvalidToken+")"), true
	}
	return "", false
}

// notRun is a tool error's text.
func notRun(tool, why string) string {
	return `The tool "` + tool + `" was not run: ` + why + "."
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
