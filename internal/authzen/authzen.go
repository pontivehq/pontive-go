// Package authzen calls the authz host's AuthZEN routes and reads their
// answers, for the authz package and the resource server's approval checks.
package authzen

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/approval"
	"github.com/pontivehq/pontive-go/internal/mgmt"
	"github.com/pontivehq/pontive-go/internal/urlx"
)

const maxResponseBytes = 8 << 20

// URLFor is the authz host for a management API origin (api-route-review
// D11): https://api.us.pontive.com/v1 → https://authz.us.pontive.com.
func URLFor(managementURL string) string {
	base := mgmt.Base(managementURL)
	u, ok := urlx.ParseAbsolute(base)
	if !ok || !strings.HasPrefix(strings.ToLower(u.Hostname()), "api.") {
		return base
	}
	u.Host = "authz." + u.Host[len("api."):]
	return urlx.TrimSlash(urlx.Origin(u) + u.EscapedPath())
}

// Refusal is a non-2xx answer.
type Refusal struct {
	Status  int
	Code    string
	Message string
}

func (e *Refusal) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("authz %d %s: %s", e.Status, e.Code, e.Message)
	}
	return fmt.Sprintf("authz %d: %s", e.Status, e.Message)
}

// Client POSTs to one authz host's /access/v1.
type Client struct {
	base   string
	tokens *mgmt.TokenSource
	client *http.Client
}

// New returns a client. authzURL is the host (no /access/v1); issuer is
// needed only for client credentials.
func New(authzURL, managementURL, issuer string, credential pontive.Credential, client *http.Client, logger *slog.Logger) *Client {
	return &Client{
		base:   urlx.TrimSlash(authzURL) + "/access/v1",
		tokens: mgmt.NewTokenSource(credential, managementURL, urlx.TrimSlash(issuer), client, logger),
		client: client,
	}
}

// Post sends a JSON body to path and decodes the answer into out. Every
// AuthZEN call is a POST, so a token never goes in a URL, where proxies and
// access logs keep it. A non-2xx answer is a *Refusal.
func (c *Client) Post(ctx context.Context, path string, body, out any) error {
	token, err := c.tokens.Token(ctx)
	if err != nil {
		return err
	}
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", pontive.UserAgent)
	res, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes))
	if err != nil {
		return err
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		code, message := refusal(raw)
		if message == "" {
			message = fmt.Sprintf("authorization request failed: %d", res.StatusCode)
		}
		return &Refusal{Status: res.StatusCode, Code: code, Message: message}
	}
	return json.Unmarshal(raw, out)
}

// refusal reads a refusal's code and message. The authz host answers
// {error: {code, message}}; an OAuth-style {error, error_description} and a
// flat {code, message} are read too.
func refusal(raw []byte) (code, message string) {
	var body map[string]any
	if json.Unmarshal(raw, &body) != nil {
		return "", ""
	}
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	if e, ok := body["error"].(map[string]any); ok {
		return str(e, "code"), str(e, "message")
	}
	code = str(body, "error")
	if code == "" {
		code = str(body, "code")
	}
	message = str(body, "error_description")
	if message == "" {
		message = str(body, "message")
	}
	return code, message
}

// Subject is an AuthZEN subject.
type Subject struct {
	Type       string             `json:"type"`
	ID         string             `json:"id"`
	Properties *SubjectProperties `json:"properties,omitempty"`
}

// SubjectProperties are a subject's properties: for a check by token, the
// API's identifier, which the token's aud must hold (pontive-spec 08, Check
// by token; 58 §12 finding 2).
type SubjectProperties struct {
	Audience string `json:"audience,omitempty"`
}

// TokenSubject is a check by token: Pontive derives the caller from it, and
// refuses it invalid_token when its aud lacks audience, the API's
// identifier, which is left out when empty.
func TokenSubject(token, audience string) Subject {
	s := Subject{Type: "token", ID: token}
	if audience != "" {
		s.Properties = &SubjectProperties{Audience: audience}
	}
	return s
}

// Context is a check's context: the approval parts (pontive-spec 51 §7.1,
// §10.2), any of them left out when empty.
type Context struct {
	Approval          *ApprovalContext `json:"approval,omitempty"`
	ApprovalRequestID string           `json:"approval_request_id,omitempty"`
	Tool              string           `json:"tool,omitempty"`
}

// ApprovalContext is context.approval. Present, even empty, it makes the
// check an action check.
type ApprovalContext struct {
	Summary       string `json:"summary,omitempty"`
	DetailsDigest string `json:"details_digest,omitempty"`
}

// ActionContext is the context of an action check for c.
func ActionContext(c approval.Context, tool string) *Context {
	return &Context{
		Approval:          &ApprovalContext{Summary: c.Summary, DetailsDigest: c.DetailsDigest},
		ApprovalRequestID: c.RequestID,
		Tool:              tool,
	}
}

// Decision is one evaluation's answer.
type Decision struct {
	Decision bool `json:"decision"`
	Context  struct {
		// Principal is the verified token's, echoed for a check by token.
		Principal *struct {
			Scope string `json:"scope"`
		} `json:"principal"`
		Reason string `json:"reason"`
		// RefusedSide is, for not_permitted on a delegated principal, the
		// side that refused: subject, actor or both.
		RefusedSide     string       `json:"refused_side"`
		ApprovalRequest *RequestJSON `json:"approval_request"`
		// RetryAfter, in seconds, also when there is no request.
		RetryAfter float64 `json:"retry_after"`
	} `json:"context"`
}

// RequestJSON is an answer's approval_request.
type RequestJSON struct {
	ID         string  `json:"id"`
	Status     string  `json:"status"`
	URL        string  `json:"url"`
	ExpiresAt  string  `json:"expires_at"`
	RetryAfter float64 `json:"retry_after"`
}

// Request is r as the approval package's.
func (r *RequestJSON) Request() *approval.Request {
	if r == nil || (r.ID == "" && r.URL == "") {
		return nil
	}
	out := &approval.Request{ID: r.ID, Status: r.Status, URL: r.URL}
	if t, err := time.Parse(time.RFC3339, r.ExpiresAt); err == nil {
		out.ExpiresAt = t
	}
	if r.RetryAfter > 0 {
		out.RetryAfter = time.Duration(r.RetryAfter * float64(time.Second))
	}
	return out
}

// Approval is the *approval.RequiredError a denied answer stands for, or nil
// when it was denied for another reason (or allowed).
func (d *Decision) Approval(action, resourceType, resourceID, tool string) *approval.RequiredError {
	if d.Decision || !approval.IsReason(d.Context.Reason) {
		return nil
	}
	e := &approval.RequiredError{
		Reason:       d.Context.Reason,
		Request:      d.Context.ApprovalRequest.Request(),
		Action:       action,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Tool:         tool,
	}
	if e.Request != nil {
		e.RetryAfter = e.Request.RetryAfter
	}
	if e.RetryAfter == 0 && d.Context.RetryAfter > 0 {
		e.RetryAfter = time.Duration(d.Context.RetryAfter * float64(time.Second))
	}
	return e
}

// Failure is how an action check that did not answer is treated
// (pontive-spec 51 §10.2: a gate fails closed).
type Failure int

// The Failure kinds.
const (
	// Unavailable: the credential was refused, the host failed, answered
	// something unreadable, or could not be reached. The gated call is
	// refused approval_unavailable, never let through.
	Unavailable Failure = iota
	// InvalidToken: the host answered invalid_token for the subject token
	// (400), not for the credential (401). The caller's token is bad.
	InvalidToken
	// Refused: the host refused the caller itself (actor_invalid,
	// actor_refused): a deny.
	Refused
	// Canceled: the request's context ended.
	Canceled
)

// Classify says what an error from Post on an action check means.
func Classify(ctx context.Context, err error) Failure {
	if ctx.Err() != nil {
		return Canceled
	}
	var refused *Refusal
	if errors.As(err, &refused) {
		switch {
		case refused.Code == "invalid_token" && refused.Status != http.StatusUnauthorized:
			return InvalidToken
		case refused.Code == "actor_invalid" || refused.Code == "actor_refused":
			return Refused
		}
	}
	return Unavailable
}
