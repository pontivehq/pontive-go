package management

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// APIError is a refusal from the API: a non-2xx answer, with the API's error
// envelope (pontive-api-design-spec, Error Handling). Match a kind with
// errors.Is and the sentinels below, or read Code for the precise reason:
//
//	var apiErr *management.APIError
//	if errors.As(err, &apiErr) && apiErr.Code == "seat_limit_reached" { … }
//	if errors.Is(err, management.ErrNotFound) { … }
type APIError struct {
	// StatusCode is the HTTP status.
	StatusCode int
	// Type is the error's category: validation_error, authentication_error,
	// authorization_error, not_found, conflict_error, rate_limit_error or
	// internal_error.
	Type string
	// Code is the machine-readable reason, such as permission_denied or
	// seat_limit_reached.
	Code string
	// Message is a human-readable description.
	Message string
	// Param names the request parameter the error is about, when there is one.
	Param string
	// DocURL links to documentation about the error, when there is some.
	DocURL string
	// Details are per-field findings, on a refusal that has them.
	Details []ErrorDetail
	// RequestID is the X-Request-ID the API answered with; quote it to support.
	RequestID string
	// Header is the response's headers.
	Header http.Header
	// Body is the response body as it came.
	Body []byte
}

// ErrorDetail is one per-field finding of an [APIError].
type ErrorDetail struct {
	Field   string `json:"field,omitempty"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
	Path    string `json:"path,omitempty"`
}

func (e *APIError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "pontive: %d", e.StatusCode)
	if e.Code != "" {
		b.WriteString(" " + e.Code)
	}
	if e.Message != "" {
		b.WriteString(": " + e.Message)
	}
	if e.RequestID != "" {
		b.WriteString(" (request " + e.RequestID + ")")
	}
	return b.String()
}

// The kinds of [APIError], for errors.Is.
var (
	ErrBadRequest         = errors.New("pontive: bad request")          // 400
	ErrUnauthorized       = errors.New("pontive: unauthorized")         // 401
	ErrForbidden          = errors.New("pontive: forbidden")            // 403
	ErrNotFound           = errors.New("pontive: not found")            // 404
	ErrConflict           = errors.New("pontive: conflict")             // 409
	ErrPreconditionFailed = errors.New("pontive: precondition failed")  // 412
	ErrUnprocessable      = errors.New("pontive: unprocessable entity") // 422
	ErrRateLimited        = errors.New("pontive: rate limited")         // 429
	ErrServer             = errors.New("pontive: server error")         // 5xx
)

// The actor limits' refusals and consume_busy (pontive-spec 39, Error
// Handling): each matched by errors.Is beside its status's sentinel.
var (
	// ErrActorLimitConflict, a 409: the Customer already has an actor limit
	// in this source for the same target, counts and measure. Change that one
	// instead.
	ErrActorLimitConflict = errors.New("pontive: actor_limit_conflict")
	// ErrActorLimitQuotaReached, a 409: the limit would pass a cap: the
	// Customer's 100 in its source, the instance's limits.actor_limits, a
	// package's 20 or billing settings' 20 defaults.
	ErrActorLimitQuotaReached = errors.New("pontive: actor_limit_quota_reached")
	// ErrActorLimitFromPlan, a 409: an update or delete through
	// Billing.ActorLimits of a plan limit, a default included. A plan limit
	// changes by a contract edit, set_actor_limit or unset_actor_limit, or in
	// billing settings' default_actor_limits.
	ErrActorLimitFromPlan = errors.New("pontive: actor_limit_from_plan")
	// ErrActorLimitNotAllowed, a 403: an end customer set a customer-layer
	// limit while the package's self_service.actor_limits is off. A delete is
	// still allowed, and the limits already set stay in force.
	ErrActorLimitNotAllowed = errors.New("pontive: actor_limit_not_allowed")
	// ErrActorLimitNotEditable, a 403: an end customer changed a plan or
	// manual limit, or the client updated a customer one. Only the source
	// that set a limit changes it.
	ErrActorLimitNotEditable = errors.New("pontive: actor_limit_not_editable")
	// ErrActorLimitTargetInvalid, a 422: a target the limit's source does not
	// take: a named one in a package or a default; in the customer layer one
	// that is not the Customer's own member, agent or service account, a
	// named secret_key or external one, or each with service_account; or
	// counts on a target that is not a person. Param and Details name the
	// field.
	ErrActorLimitTargetInvalid = errors.New("pontive: actor_limit_target_invalid")
	// ErrActorLimitMeasureUnsupported, a 422: a feature measure on a feature
	// that is not consumable, or a pricing_unit measure over a product priced
	// in the unit by a graduated, volume or package rate, or on a max, latest
	// or unique_count meter.
	ErrActorLimitMeasureUnsupported = errors.New("pontive: actor_limit_measure_unsupported")
	// ErrConsumeBusy, a 429: a consume could not take its lock in time. The
	// client already retried it after each Retry-After with the same
	// transaction id; this is what is left after the retries. Try again later
	// with the same transaction id, which never consumes twice;
	// [APIError.RetryAfter] says when.
	ErrConsumeBusy = errors.New("pontive: consume_busy")
	// ErrIdempotencyKeyReused, a 422: a consume, a hold or a decision
	// repeated a transaction id recorded for another call, by its
	// call_digest, or for another Customer, event type or attribution
	// (pontive-spec 39, Replay bounds; 56 §5.5). Nothing was consumed or
	// held, and the call must not run: make it again with a new transaction
	// id.
	ErrIdempotencyKeyReused = errors.New("pontive: idempotency_key_reused")
	// ErrIdempotencyKeyExhausted, a 422: a replay of a recorded transaction
	// id more than 24 hours after its first decision, or past its third
	// replay (pontive-spec 39, Replay bounds; 56 §5.5). Nothing was consumed
	// or held, and the call must not run: make it again with a new
	// transaction id.
	ErrIdempotencyKeyExhausted = errors.New("pontive: idempotency_key_exhausted")
)

// The installed-agent limit's refusal, the catalog templates' and the catalog
// import's (pontive-spec 57 §6.5, §7.2; 34, Catalog templates), each matched
// by errors.Is beside its status's sentinel.
var (
	// ErrInstalledAgentLimitReached, a 409: an install, an organization
	// agent's creation or a resume would take the organization past one of
	// its installed-agent limits. [APIError.InstalledAgentLimitReached]
	// names the limit's agents filter and its limit. Lowering a limit
	// removes no installation.
	ErrInstalledAgentLimitReached = errors.New("pontive: installed_agent_limit_reached")
	// ErrTemplateNotFound, a 404: no catalog template, or no version of it,
	// by the key or version given.
	ErrTemplateNotFound = errors.New("pontive: template_not_found")
	// ErrTemplateParametersInvalid, a 422: a preview's or an import's
	// parameter is unknown or out of range, or a required one is missing.
	// Details hold one entry per parameter, its Field parameters.<key> on a
	// preview and template.parameters.<key> on an import by reference.
	ErrTemplateParametersInvalid = errors.New("pontive: template_parameters_invalid")
	// ErrEffectiveAtBeforeRates, a 422: a catalog import's effective_at would
	// end a rate series on a rate card the instance has while the document's
	// first rate of that series starts later, leaving the series unpriced in
	// between; for a template, any effective_at before the first of its
	// version's month on a card priced earlier. Param is effective_at, and
	// the message names the earliest effective_at that leaves no gap.
	// Refused on a dry run too; a create_only import never is.
	ErrEffectiveAtBeforeRates = errors.New("pontive: effective_at_before_rates")
)

// The codes of the refusals above, as APIError.Code carries them.
const (
	CodeActorLimitConflict           = "actor_limit_conflict"
	CodeActorLimitQuotaReached       = "actor_limit_quota_reached"
	CodeActorLimitFromPlan           = "actor_limit_from_plan"
	CodeActorLimitNotAllowed         = "actor_limit_not_allowed"
	CodeActorLimitNotEditable        = "actor_limit_not_editable"
	CodeActorLimitTargetInvalid      = "actor_limit_target_invalid"
	CodeActorLimitMeasureUnsupported = "actor_limit_measure_unsupported"
	CodeConsumeBusy                  = "consume_busy"
	CodeIdempotencyKeyReused         = "idempotency_key_reused"
	CodeIdempotencyKeyExhausted      = "idempotency_key_exhausted"
	CodeInstalledAgentLimitReached   = "installed_agent_limit_reached"
	CodeTemplateNotFound             = "template_not_found"
	CodeTemplateParametersInvalid    = "template_parameters_invalid"
	CodeEffectiveAtBeforeRates       = "effective_at_before_rates"
)

// coded is each code sentinel's status and code: a code matches only with
// the status it is documented at.
var coded = map[error]struct {
	status int
	code   string
}{
	ErrActorLimitConflict:           {http.StatusConflict, CodeActorLimitConflict},
	ErrActorLimitQuotaReached:       {http.StatusConflict, CodeActorLimitQuotaReached},
	ErrActorLimitFromPlan:           {http.StatusConflict, CodeActorLimitFromPlan},
	ErrActorLimitNotAllowed:         {http.StatusForbidden, CodeActorLimitNotAllowed},
	ErrActorLimitNotEditable:        {http.StatusForbidden, CodeActorLimitNotEditable},
	ErrActorLimitTargetInvalid:      {http.StatusUnprocessableEntity, CodeActorLimitTargetInvalid},
	ErrActorLimitMeasureUnsupported: {http.StatusUnprocessableEntity, CodeActorLimitMeasureUnsupported},
	ErrConsumeBusy:                  {http.StatusTooManyRequests, CodeConsumeBusy},
	ErrIdempotencyKeyReused:         {http.StatusUnprocessableEntity, CodeIdempotencyKeyReused},
	ErrIdempotencyKeyExhausted:      {http.StatusUnprocessableEntity, CodeIdempotencyKeyExhausted},
	ErrInstalledAgentLimitReached:   {http.StatusConflict, CodeInstalledAgentLimitReached},
	ErrTemplateNotFound:             {http.StatusNotFound, CodeTemplateNotFound},
	ErrTemplateParametersInvalid:    {http.StatusUnprocessableEntity, CodeTemplateParametersInvalid},
	ErrEffectiveAtBeforeRates:       {http.StatusUnprocessableEntity, CodeEffectiveAtBeforeRates},
}

// Is matches the sentinel for the error's status, and for a code with a
// sentinel of its own, that code's at its status.
func (e *APIError) Is(target error) bool {
	if c, ok := coded[target]; ok {
		return e.StatusCode == c.status && e.Code == c.code
	}
	switch target {
	case ErrBadRequest:
		return e.StatusCode == http.StatusBadRequest
	case ErrUnauthorized:
		return e.StatusCode == http.StatusUnauthorized
	case ErrForbidden:
		return e.StatusCode == http.StatusForbidden
	case ErrNotFound:
		return e.StatusCode == http.StatusNotFound
	case ErrConflict:
		return e.StatusCode == http.StatusConflict
	case ErrPreconditionFailed:
		return e.StatusCode == http.StatusPreconditionFailed
	case ErrUnprocessable:
		return e.StatusCode == http.StatusUnprocessableEntity
	case ErrRateLimited:
		return e.StatusCode == http.StatusTooManyRequests
	case ErrServer:
		return e.StatusCode >= 500
	}
	return false
}

// RetryAfter is how long the API asked to wait before trying again, from
// its Retry-After header: seconds, or an HTTP date counted from now. ok is
// false when it named none, as most refusals do; a 429 and a 503 may.
func (e *APIError) RetryAfter() (d time.Duration, ok bool) {
	return retryAfter(e.Header)
}

// retryAfter reads a Retry-After header: seconds, or an HTTP date counted
// from now.
func retryAfter(h http.Header) (time.Duration, bool) {
	ra := strings.TrimSpace(h.Get("Retry-After"))
	if ra == "" {
		return 0, false
	}
	if secs, err := strconv.ParseFloat(ra, 64); err == nil {
		if !(secs >= 0) { // negative, or NaN
			return 0, false
		}
		return time.Duration(min(secs, maxRetryAfter.Seconds()) * float64(time.Second)), true
	}
	if t, err := http.ParseTime(ra); err == nil {
		return max(time.Until(t), 0), true
	}
	return 0, false
}

// maxRetryAfter caps a Retry-After read as seconds, so it fits a Duration.
const maxRetryAfter = 24 * time.Hour

func newAPIError(res *http.Response, raw []byte) *APIError {
	e := &APIError{StatusCode: res.StatusCode, Header: res.Header, Body: raw, RequestID: res.Header.Get("X-Request-ID")}
	var env struct {
		Error struct {
			Type    string        `json:"type"`
			Code    string        `json:"code"`
			Message string        `json:"message"`
			Param   string        `json:"param"`
			DocURL  string        `json:"doc_url"`
			Details []ErrorDetail `json:"details"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &env) == nil {
		e.Type, e.Code, e.Message = env.Error.Type, env.Error.Code, env.Error.Message
		e.Param, e.DocURL, e.Details = env.Error.Param, env.Error.DocURL, env.Error.Details
	}
	if e.Message == "" {
		e.Message = http.StatusText(res.StatusCode)
	}
	return e
}

// ConnectionError is a call that got no answer: a network failure or a
// response that could not be read.
type ConnectionError struct{ Err error }

func (e *ConnectionError) Error() string { return "pontive: connection error: " + e.Err.Error() }
func (e *ConnectionError) Unwrap() error { return e.Err }
