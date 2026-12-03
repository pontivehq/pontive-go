package management

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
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

// Is matches the sentinel for the error's status.
func (e *APIError) Is(target error) bool {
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
