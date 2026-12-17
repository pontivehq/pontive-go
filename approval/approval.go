// Package approval is Pontive's agent approvals (pontive-spec 51) for Go
// servers and agents: the "approval required" answer of an action check, the
// details digest that ties a one-call approval to the exact call, and CIBA
// (OpenID Client-Initiated Backchannel Authentication, poll mode) for an agent
// that asks a person in advance.
//
// A customer marks some actions as needing a person's approval when an agent
// or a third-party client does them. Pontive's check then does not answer yes
// or no: it answers approval required, with a link the approver opens. The
// resource server's check helpers turn that answer into a [*RequiredError];
// the caller retries once the person approved, and the retry is allowed.
//
// The resourceserver and authz packages make the checks; this package holds
// what they share and what an agent needs:
//
//   - [RequiredError], what an action check answers while approval is needed,
//     and its [RequiredError.Response] for an HTTP API, as data or written
//     by [RequiredError.WriteResponse].
//   - [Context], what an action check sends: the summary the approver is
//     shown and the details digest.
//   - [Digest], [DigestJSON] and [Canonicalize]: SHA-256 over RFC 8785
//     canonical JSON, the same in every Pontive SDK.
//   - [CIBA], the agent's side: ask for an approval with
//     /oauth2/bc-authorize, then poll the token endpoint.
package approval

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/internal/respond"
)

// The reasons a check answers false for approval (pontive-spec 51 §7.1,
// §13, §14), and the SDK's own ReasonUnavailable.
const (
	// ReasonRequired: a person must approve first. Retry after approval.
	ReasonRequired = "approval_required"
	// ReasonDenied: the approver denied the request. A retry makes a new one.
	ReasonDenied = "approval_denied"
	// ReasonExpired: nobody decided in time, or the approval went unused. A
	// retry makes a new request.
	ReasonExpired = "approval_expired"
	// ReasonQueueFull: the caller has too many pending requests; none was made.
	ReasonQueueFull = "approval_queue_full"
	// ReasonRateLimited: the caller made too many requests this minute.
	ReasonRateLimited = "approval_rate_limited"
	// ReasonLimitReached: the plan's approval requests are used up. The
	// action is refused, never allowed without approval.
	ReasonLimitReached = "approval_limit_reached"
	// ReasonUnavailable: approval is needed and cannot be asked for: the
	// resource server has no credential to check with, or the authz host
	// refused the credential, failed, or could not be reached. It fails
	// closed: a rule is never optional.
	ReasonUnavailable = "approval_unavailable"
)

// Sentinels for errors.Is on a *RequiredError, one per reason.
var (
	ErrRequired     = errors.New("approval: " + ReasonRequired)
	ErrDenied       = errors.New("approval: " + ReasonDenied)
	ErrExpired      = errors.New("approval: " + ReasonExpired)
	ErrQueueFull    = errors.New("approval: " + ReasonQueueFull)
	ErrRateLimited  = errors.New("approval: " + ReasonRateLimited)
	ErrLimitReached = errors.New("approval: " + ReasonLimitReached)
	ErrUnavailable  = errors.New("approval: " + ReasonUnavailable)
)

var sentinels = map[error]string{
	ErrRequired:     ReasonRequired,
	ErrDenied:       ReasonDenied,
	ErrExpired:      ReasonExpired,
	ErrQueueFull:    ReasonQueueFull,
	ErrRateLimited:  ReasonRateLimited,
	ErrLimitReached: ReasonLimitReached,
	ErrUnavailable:  ReasonUnavailable,
}

// IsReason reports whether reason is one a check answers for approval.
func IsReason(reason string) bool {
	for _, r := range sentinels {
		if r == reason {
			return true
		}
	}
	return false
}

// Context is an action check's context.approval (pontive-spec 51 §7.1). An
// action check is one the resource server makes because it is about to act:
// it may spend an approval or ask for one. Every field is optional; the zero
// Context is still an action check.
type Context struct {
	// Summary is shown to the approver, 1 to 200 characters of plain text:
	// "Pay invoice INV-0042, $2,500.00 to Globex". Without one Pontive writes
	// "{action} on {resource}". Display only, never matched.
	Summary string
	// DetailsDigest binds a one-call approval to the exact call the approver
	// saw: Digest of the call's details. Pontive never sees the details.
	DetailsDigest string
	// RequestID pins the approval request to use (context.approval_request_id),
	// such as the one a CIBA token's authorization_details names. Optional:
	// the binding finds the request anyway, and one that does not match the
	// call is ignored.
	RequestID string
}

// Request is the approval request an answer names.
type Request struct {
	// ID is apr_…; also CIBA's auth_req_id.
	ID string
	// Status is pending, approved, used, denied, expired or canceled.
	Status string
	// URL is the hosted page the approver opens to decide.
	URL string
	// ExpiresAt is when a pending request expires; zero when not sent.
	ExpiresAt time.Time
	// RetryAfter is how long to wait before retrying; zero when not sent.
	RetryAfter time.Duration
}

// RequiredError is a check that answered false for approval: approval is
// required (ErrRequired), or the last request was denied or expired, or no
// request could be made. Use errors.As to read it and errors.Is with a
// sentinel (ErrRequired, ErrDenied, …) for its reason.
type RequiredError struct {
	// Reason is one of the Reason* constants.
	Reason string
	// Request is the approval request behind the answer; nil when there is
	// none, such as a batch item or listing row that no action check asked
	// about yet, or a full queue.
	Request *Request
	// Action is the permission or scope the check named.
	Action string
	// ResourceType and ResourceID are the resource it named.
	ResourceType string
	ResourceID   string
	// Tool is the MCP tool, for a tool gate.
	Tool string
	// RetryAfter is how long to wait before retrying, from the request or
	// the answer's context.retry_after; zero when not said.
	RetryAfter time.Duration
	// Message says more, for logs; for ReasonUnavailable, why.
	Message string
}

func (e *RequiredError) Error() string {
	msg := "pontive: " + e.Reason
	if e.Action != "" {
		msg += " for " + e.Action
	}
	if e.Request != nil && e.Request.URL != "" {
		msg += ": " + e.Request.URL
	}
	if e.Message != "" {
		msg += " (" + e.Message + ")"
	}
	return msg
}

// Is matches the sentinel of the error's reason.
func (e *RequiredError) Is(target error) bool {
	reason, ok := sentinels[target]
	return ok && reason == e.Reason
}

// RequestID is the approval request's id, or "".
func (e *RequiredError) RequestID() string {
	if e.Request == nil {
		return ""
	}
	return e.Request.ID
}

// URL is the hosted approval page, or "".
func (e *RequiredError) URL() string {
	if e.Request == nil {
		return ""
	}
	return e.Request.URL
}

// ResponseBody is the JSON an HTTP API answers its caller with
// (pontive-spec 51 §7.2): {"error": {"code", "message", "approval_request_id",
// "approval_url", "retry_after"}}, the last three when known.
func (e *RequiredError) ResponseBody() map[string]any {
	body := map[string]any{"code": e.Reason, "message": e.message()}
	if r := e.Request; r != nil {
		if r.ID != "" {
			body["approval_request_id"] = r.ID
		}
		if r.URL != "" {
			body["approval_url"] = r.URL
		}
		if !r.ExpiresAt.IsZero() {
			body["expires_at"] = r.ExpiresAt.UTC().Format(time.RFC3339)
		}
	}
	if e.RetryAfter > 0 {
		body["retry_after"] = int(e.RetryAfter.Seconds())
	}
	return map[string]any{"error": body}
}

// Response is the answer an HTTP API sends its caller for the refusal
// (pontive-spec 51 §7.2), as data: 403, a Retry-After header when the
// request says when to retry, and ResponseBody as JSON.
func (e *RequiredError) Response() *pontive.Response {
	r := respond.JSON(http.StatusForbidden, e.ResponseBody())
	if s := int(e.RetryAfter.Seconds()); s > 0 {
		r.Header.Set("Retry-After", strconv.Itoa(s))
	}
	return r
}

// WriteResponse answers an HTTP request with the refusal's Response.
func (e *RequiredError) WriteResponse(w http.ResponseWriter) {
	e.Response().Write(w)
}

// ToolResultText is the text of an MCP tool error result for the refusal
// (pontive-spec 51 §7.2): what happened and, when there is one, the approval
// URL to open before calling the tool again.
func (e *RequiredError) ToolResultText() string {
	return e.message()
}

func (e *RequiredError) message() string {
	what := "This call"
	if e.Tool != "" {
		what = fmt.Sprintf("The call to %s", e.Tool)
	}
	url := e.URL()
	switch e.Reason {
	case ReasonRequired:
		if url == "" {
			return what + " needs a person's approval first."
		}
		return fmt.Sprintf("%s needs a person's approval. Ask them to open %s and approve it, then make the same call again.", what, url)
	case ReasonDenied:
		return what + " was denied by its approver. Making it again asks for a new approval."
	case ReasonExpired:
		return what + "'s approval request expired. Making it again asks for a new approval."
	case ReasonQueueFull:
		return what + " needs approval, but too many approval requests are pending. Wait for some to be decided." + e.retryIn()
	case ReasonRateLimited:
		return what + " needs approval, but too many approval requests were made just now. Retry later." + e.retryIn()
	case ReasonLimitReached:
		return what + " needs approval, but this instance's approval requests are used up for the period."
	case ReasonUnavailable:
		return what + " needs a person's approval, which this server cannot ask for right now (approval_unavailable). It was not made."
	}
	return what + " was refused: " + e.Reason
}

// retryIn says when to retry, when the answer said: " Try again in 30 seconds."
func (e *RequiredError) retryIn() string {
	s := int(e.RetryAfter.Seconds())
	if s <= 0 {
		return ""
	}
	if s == 1 {
		return " Try again in 1 second."
	}
	return fmt.Sprintf(" Try again in %d seconds.", s)
}
