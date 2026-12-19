package transactions

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pontivehq/pontive-go/approval"
	"github.com/pontivehq/pontive-go/billing"
	"github.com/pontivehq/pontive-go/internal/holds"
	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourceserver"
)

// DefaultBusyTimeout bounds the retries of a decision answered consume_busy
// when its context has no deadline of its own.
const DefaultBusyTimeout = 10 * time.Second

// maxTransactionID is the longest transaction id the API takes.
const maxTransactionID = 128

// A hold's bounds (pontive-spec 56 §5.9).
const (
	maxLines   = 10
	minHoldTTL = 30 * time.Second
	maxHoldTTL = time.Hour
)

// The codes of the decision route's errors this package reads (pontive-spec
// 56 §8).
const (
	codeConsumeBusy              = "consume_busy"
	codeCustomerUnresolved       = "customer_unresolved"
	codeAuthorizationUnavailable = "authorization_unavailable"
	codeEntitlementUnavailable   = "entitlement_unavailable"
	codeHoldNotFound             = "hold_not_found"
	codeInvalidToken             = "invalid_token"
	codeTransactionIDRequired    = "transaction_id_required"
)

const warnPrefix = "[pontive] "

var (
	// ErrInvalidConfig is wrapped by every configuration error New returns.
	ErrInvalidConfig = errors.New("transactions: invalid configuration")
	// ErrInvalidRequest is wrapped by the refusal of a decision, a settle or
	// a release that lacks what the API requires; nothing was sent. One the
	// caller can fix is a *CallerError, which says what to change; any
	// other is the server's own to fix.
	ErrInvalidRequest = errors.New("transactions: invalid request")
	// ErrTransactionIDRequired is a decision without a TransactionID, which
	// the SDK never makes up: nothing was asked. It wraps ErrInvalidRequest,
	// and WriteError answers it 400 transaction_id_required.
	ErrTransactionIDRequired = fmt.Errorf("%w: a TransactionID is required, the same on every retry of the call", ErrInvalidRequest)
	// ErrCustomerUnresolved is a decision no Customer pays for
	// (customer_unresolved, pontive-spec 33, Who pays, by token): the token
	// names no organization and no CustomerID was passed, or the
	// organization has no Customer. Nothing was consumed or held. It is the
	// billing package's own sentinel.
	ErrCustomerUnresolved = billing.ErrCustomerUnresolved
	// ErrHoldClosed is a settle or a release of a hold this handle already
	// settled or released.
	ErrHoldClosed = errors.New("transactions: the hold is already settled or released")
	// ErrClosed is a settle or a release after Close.
	ErrClosed = errors.New("transactions: the client is closed")
)

// Config configures a [Client]. Every field is optional.
type Config struct {
	// Management sends the decisions, the settles and the releases. Its
	// credential is a secret key with the decision role (sys:authz:check,
	// sys:billing:check, sys:meter:ingest and instance:read; pontive-spec 56
	// D3). Explain needs sys:authz:explain besides, which the decision role
	// does not hold. Default: management.New(management.Config{}),
	// PONTIVE_SECRET_KEY.
	Management *management.Client
	// BusyTimeout is how long a decision answered consume_busy is retried,
	// after each Retry-After, when its context has no deadline; with one,
	// the deadline bounds the retries. DefaultBusyTimeout when zero; a
	// negative value turns the retries off.
	BusyTimeout time.Duration
	// OnError receives what was sent off the response path and failed: a
	// *BackgroundError for a settle, a release, or the consume or hold of a
	// call let through while billing did not answer. It is called from the goroutine
	// that sent, so it must not block for long. Default: logged.
	OnError func(error)
	// Logger receives background failures when OnError is nil, and the
	// middleware's errors that no answer carries: why a call could not be
	// decided as sent, or could not be decided at all. slog.Default() when
	// nil.
	Logger *slog.Logger
}

// Client decides paid calls for verified principals (pontive-spec 56 §6.1).
// Safe for concurrent use; create one per process and Close it on shutdown,
// so the settles and releases it sends in the background are delivered.
type Client struct {
	api         *management.Client
	busyTimeout time.Duration
	onError     func(error)
	logger      *slog.Logger
	memory      *holds.Memory
	queue       *holds.Queue
	// late counts the late writes queued and not yet recorded or given up.
	late atomic.Int64
}

// New returns a client.
func New(cfg Config) (*Client, error) {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	api := cfg.Management
	if api == nil {
		var err error
		if api, err = management.New(management.Config{Logger: logger}); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
		}
	}
	busy := cfg.BusyTimeout
	switch {
	case busy == 0:
		busy = DefaultBusyTimeout
	case busy < 0:
		busy = 0
	}
	c := &Client{api: api, busyTimeout: busy, onError: cfg.OnError, logger: logger, memory: holds.NewMemory()}
	c.queue = holds.NewQueue(c.report, ErrClosed)
	return c, nil
}

// Flush waits until everything sent in the background before it, the
// settles, the releases and the consumes and holds of calls let through, is
// delivered or reported to OnError, or ctx ends.
func (c *Client) Flush(ctx context.Context) error {
	return c.queue.Wait(ctx)
}

// PendingLateWrites is how many late writes the client holds in memory:
// the usage of calls let through while billing did not answer
// ([Decision].Unavailable), queued and not yet recorded by billing or given
// up. A consume-mode call's is queued by its decision, a hold's by its
// Settle, one for all its lines. Each leaves the count once billing records
// it, or when it is given up and reported to OnError; Flush and Close wait
// for them. Read it for a gauge, or before Close to say what a shutdown
// waits for.
func (c *Client) PendingLateWrites() int {
	return int(c.late.Load())
}

// Close stops taking settles and releases, and waits for what is pending.
// When ctx ends first, what is still unsent is abandoned and reported to
// OnError, and Close returns ctx's error. Decisions still work after Close;
// a settle or a release answers ErrClosed.
func (c *Client) Close(ctx context.Context) error {
	if err := c.queue.Close(ctx); err != nil {
		return fmt.Errorf("transactions: closed before every settle and release was sent: %w", err)
	}
	return nil
}

// report hands a background failure to OnError, or logs it.
func (c *Client) report(err error) {
	if c.onError != nil {
		c.onError(err)
		return
	}
	c.logger.Error(warnPrefix+"a decision's background call failed", "error", err)
}

// Resource is the object a permission is decided on, as AuthZEN's resource:
// a resource of a custom type, an organization (type org), or a tool gate's
// API (type sys_api, id api_…, with the scope as the permission).
type Resource struct {
	Type string
	ID   string
}

// Approval is what a person approving the call sees, where an approval rule
// applies, and what binds a one-call approval to the call (pontive-spec 51
// §7.1). A decision is an action check whether or not it is set: it only
// adds the summary and the binding.
type Approval struct {
	// Summary is shown to the approver, 1 to 200 characters: "Pay invoice
	// INV-0042, $2,500.00 to Globex".
	Summary string
	// Details are the call's details, digested here with approval.Digest and
	// never sent, so a one-call approval is spent only on the call the
	// approver saw.
	Details any
	// DetailsDigest is the digest, when you made it; it wins over Details.
	DetailsDigest string
}

// ConsumeRequest is a paid call whose price is known before it runs: its
// authorization and the consume of its quantity, decided together.
type ConsumeRequest struct {
	// Permission is your permission key, such as invoice_pay; a tool gate's
	// is the scope. Required.
	Permission string
	// Resource is the object the permission is decided on. Required.
	Resource Resource
	// Feature is the metered feature consumed, on a count or sum meter.
	// Required.
	Feature string
	// Quantity is how much is consumed, a decimal such as "12" or "0.5"; 1
	// when empty.
	Quantity string
	// TransactionID is the call's, fixed when it is made and the same on
	// every retry of it, unique in the instance: a decision repeated with it
	// replays the consume and charges nothing again, within billing's replay
	// bounds: the same Call, at most 3 times within 24 hours. Required; the
	// SDK never generates one.
	TransactionID string
	// Call is the call the decision pays for: the tool and its arguments,
	// or the route and its details. Its digest is sent as call_digest, and a
	// replay of TransactionID for another call is refused
	// idempotency_key_reused. Required; ConsumeMiddleware sets RouteCall's
	// when the build leaves it empty, and resourceserver/mcpsdk's
	// ToolTransactions the tool call's.
	Call Call
	// EventType is the usage event's type; required when the feature's meter
	// has several.
	EventType string
	// Properties are the usage event's properties.
	Properties map[string]any
	// Approval is what an approver sees, where a rule applies.
	Approval *Approval
	// Scopes the token must have been granted, tested before anything is
	// asked (pontive-spec 56 D7): a token without one is refused 403
	// insufficient_scope, and no approval is spent or asked for.
	Scopes []string
	// CustomerID is the cus_… id of the Customer that pays, whatever the
	// token carries. Default: the token's organization's Customer.
	CustomerID string
	// Explain adds each half's explanation to the decision, for debugging
	// (pontive-spec 56 §7). It needs sys:authz:explain besides the decision
	// role; never forward it to the caller.
	Explain bool
}

// Line is one line of a hold: a feature and the most the call can use of
// it.
type Line struct {
	// Feature is the metered feature's key. Required.
	Feature string
	// Quantity is the line's worst case, a decimal above zero. Required.
	Quantity string
	// EventType is the line's usage event type; required when the feature's
	// meter has several.
	EventType string
	// Properties are the line's usage event properties.
	Properties map[string]any
	// Estimated marks Quantity as an estimate, which near_limit weighs at
	// the request's EstimateMargin.
	Estimated bool
}

// HoldRequest is a paid call priced only after it runs, such as a tool that
// calls a model: its authorization, and a hold of its worst case, decided
// together. The actual usage is settled after the call ([Hold.Settle]).
type HoldRequest struct {
	// Permission is your permission key; a tool gate's is the scope.
	// Required.
	Permission string
	// Resource is the object the permission is decided on. Required.
	Resource Resource
	// Lines are the call's worst case, 1 to 10, decided together: every
	// line is held, or none. Required.
	Lines []Line
	// TTL is how long the hold lives unsettled before it expires and
	// charges its held amounts, 30 seconds to an hour, in whole seconds.
	// Billing's default, 10 minutes, when zero.
	TTL time.Duration
	// EstimateMargin, a decimal at or above zero, makes the hold answer
	// NearLimit when it would have been refused had each Estimated line been
	// 1 + EstimateMargin times its quantity.
	EstimateMargin string
	// TransactionID is the call's, as ConsumeRequest's; the settled lines'
	// usage events are {TransactionID}:{n}. Required.
	TransactionID string
	// Call is the call the decision pays for, as ConsumeRequest's; the
	// hold keeps its digest. Required; HoldMiddleware sets RouteCall's when
	// the build leaves it empty, and ToolTransactions the tool call's.
	Call Call
	// Approval is what an approver sees, where a rule applies.
	Approval *Approval
	// Scopes the token must have been granted, tested before anything is
	// asked.
	Scopes []string
	// CustomerID is the cus_… id of the Customer that pays, whatever the
	// token carries. Default: the token's organization's Customer.
	CustomerID string
	// Explain adds each half's explanation, as ConsumeRequest's.
	Explain bool
}

// Decision is an allowed decision: the route's answer (pontive-spec 56
// §5.2), with its principal, its authorization half and its entitlement
// half (EntitlementConsumption or EntitlementHold).
type Decision struct {
	*management.Decision
	// Unavailable is true when billing did not answer and the feature's
	// on_unavailable, as this process last saw it for the payer, allowed the
	// call (pontive-spec 56 §5.8). The entitlement half is then empty, and
	// the call's usage is recorded in the background once billing answers,
	// by billing's record-only consume, which records without deciding,
	// under the id a write that landed stored its event under, so it never
	// counts twice: in consume mode one under the transaction id, at once;
	// in hold mode one per settle line under {transaction_id}:{n}, when the
	// Hold is settled, then the release by transaction id of the hold a lost
	// answer may have left.
	Unavailable bool
}

// RequireAndConsume decides a paid call in one request: the authorization
// of the verified principal and the consume of the feature (pontive-spec 56
// §5). It always asks Pontive; nothing is answered from the token's claims
// (D8). The scopes are tested first (D7).
//
// It returns the allowed decision, or an error. A refusal is one of:
//   - *AuthorizationRefusedError, refused by authorization: not_permitted,
//     delegation_inactive or outside_organization;
//   - *ApprovalRequiredError, which a person's approval is needed for, or
//     an approval was denied or expired (approval.ErrRequired and the other
//     sentinels match it);
//   - *EntitlementRefusedError, refused by the entitlement half:
//     not_entitled, allowance_exhausted, an actor limit and the like;
//   - *resourceserver.BearerError, 403 insufficient_scope, without a scope
//     of Scopes; nothing was asked.
//
// Each carries the decision, never with the explanation in its text or its
// response. A 429 consume_busy is retried after its Retry-After with the
// same transaction id, until ctx's deadline or Config.BusyTimeout; one
// still busy matches management.ErrConsumeBusy. A decision no Customer pays
// for matches ErrCustomerUnresolved, and one a half of which did not answer
// is an *UnavailableError, unless the feature's on_unavailable lets it
// through ([Decision].Unavailable). [WriteError] answers any of them.
func (c *Client) RequireAndConsume(ctx context.Context, p *resourceserver.Principal, req ConsumeRequest) (*Decision, error) {
	if req.Feature == "" {
		return nil, fmt.Errorf("%w: Feature is required", ErrInvalidRequest)
	}
	body, err := c.request(p, common{
		permission: req.Permission, resource: req.Resource, transactionID: req.TransactionID, call: req.Call,
		approval: req.Approval, scopes: req.Scopes, customerID: req.CustomerID, explain: req.Explain,
	})
	if err != nil {
		return nil, err
	}
	body.Mode = management.Ptr(management.ModeConsume)
	body.Feature = management.Ptr(req.Feature)
	body.Quantity = optional(req.Quantity)
	body.EventType = optional(req.EventType)
	if len(req.Properties) > 0 {
		body.Properties = req.Properties
	}
	payer := payerOf(p, req.CustomerID)

	d, err := c.decide(ctx, body)
	if err != nil {
		if fallback, refused, handled := c.unavailable(err, payer, req.TransactionID, []string{req.Feature}); handled {
			if refused != nil {
				return nil, refused
			}
			c.consumeLater(p, req, payer, body.CallDigest)
			return &Decision{Decision: fallback, Unavailable: true}, nil
		}
		return nil, c.failure(err, payer)
	}
	c.learn(payer, d, req.Feature)
	if err := refusal(d, req.Permission, req.Resource, req.Feature); err != nil {
		return nil, err
	}
	return &Decision{Decision: d}, nil
}

// RequireAndHold decides a paid call priced after it runs, in one request:
// the authorization of the verified principal and a hold of the call's
// worst case (pontive-spec 56 §5.9). It returns the hold's handle: settle
// the actual usage after the call with [Hold.Settle], or release the hold
// when the call did not run with [Hold.Release]. Both are sent in the
// background, off the response path.
//
// Its refusals are RequireAndConsume's. When it is refused by
// authorization, it releases the transaction's hold in the background, by
// transaction id, since a retry after a lost answer may have left the first
// attempt's hold held (pontive-spec 56 §5.5); finding none is the usual
// answer, and nothing.
func (c *Client) RequireAndHold(ctx context.Context, p *resourceserver.Principal, req HoldRequest) (*Hold, error) {
	switch {
	case len(req.Lines) == 0 || len(req.Lines) > maxLines:
		return nil, fmt.Errorf("%w: Lines needs 1 to %d lines", ErrInvalidRequest, maxLines)
	case req.TTL != 0 && (req.TTL < minHoldTTL || req.TTL > maxHoldTTL || req.TTL%time.Second != 0):
		return nil, fmt.Errorf("%w: TTL is %s to %s, in whole seconds", ErrInvalidRequest, minHoldTTL, maxHoldTTL)
	}
	body, err := c.request(p, common{
		permission: req.Permission, resource: req.Resource, transactionID: req.TransactionID, call: req.Call,
		approval: req.Approval, scopes: req.Scopes, customerID: req.CustomerID, explain: req.Explain,
	})
	if err != nil {
		return nil, err
	}
	body.Mode = management.Ptr(management.ModeHold)
	features := make([]string, len(req.Lines))
	for i, l := range req.Lines {
		if l.Feature == "" || l.Quantity == "" {
			return nil, fmt.Errorf("%w: each line needs a Feature and a Quantity", ErrInvalidRequest)
		}
		features[i] = l.Feature
		line := management.DecisionLine{Feature: management.Ptr(l.Feature), Quantity: management.Ptr(l.Quantity), EventType: optional(l.EventType)}
		if l.Estimated {
			line.Estimated = management.Ptr(true)
		}
		if len(l.Properties) > 0 {
			line.Properties = l.Properties
		}
		body.Lines = append(body.Lines, line)
	}
	if req.TTL != 0 {
		body.HoldTTL = management.Ptr(int64(req.TTL / time.Second))
	}
	body.EstimateMargin = optional(req.EstimateMargin)
	payer := payerOf(p, req.CustomerID)

	d, err := c.decide(ctx, body)
	if err != nil {
		if fallback, refused, handled := c.unavailable(err, payer, req.TransactionID, features); handled {
			if refused != nil {
				return nil, refused
			}
			return c.offlineHold(p, req, payer, body.CallDigest, &Decision{Decision: fallback, Unavailable: true}), nil
		}
		return nil, c.failure(err, payer)
	}
	c.learn(payer, d, features...)
	if err := refusal(d, req.Permission, req.Resource, features[0]); err != nil {
		if d.RefusedBy != nil && *d.RefusedBy == management.RefusedByAuthorization {
			if relErr := c.releaseByTransaction(payer, req.TransactionID, req.TTL); relErr != nil {
				c.report(&BackgroundError{Op: OpReleaseByTransaction, TransactionID: req.TransactionID, Err: relErr})
			}
		}
		return nil, err
	}
	return c.newHold(p, req, payer, body.CallDigest, &Decision{Decision: d})
}

// common are what a decision of either mode takes.
type common struct {
	permission    string
	resource      Resource
	transactionID string
	call          Call
	approval      *Approval
	scopes        []string
	customerID    string
	explain       bool
}

// request is the decision's common body, refused before anything is sent
// when it lacks what the API requires or the token a scope. It names the
// API's identifier the token was verified for as audience, and the call's
// digest as call_digest (pontive-spec 56 §5.1).
func (c *Client) request(p *resourceserver.Principal, o common) (*management.DecisionRequest, error) {
	switch {
	case p == nil || p.Token == "":
		return nil, fmt.Errorf("%w: a verified principal with its token is required", ErrInvalidRequest)
	case o.permission == "":
		return nil, fmt.Errorf("%w: Permission is required", ErrInvalidRequest)
	case o.resource.Type == "" || o.resource.ID == "":
		return nil, fmt.Errorf("%w: Resource needs a Type and an ID", ErrInvalidRequest)
	}
	if err := checkTransactionID(o.transactionID); err != nil {
		return nil, err
	}
	callDigest, err := o.call.Digest()
	if err != nil {
		return nil, err
	}
	if missing := missingScopes(p, o.scopes); len(missing) > 0 {
		return nil, insufficientScope(o.scopes, missing)
	}
	body := &management.DecisionRequest{
		Token:         management.Ptr(p.Token),
		Audience:      optional(p.Audience),
		Permission:    management.Ptr(o.permission),
		Resource:      &management.DecisionResource{Type: management.Ptr(o.resource.Type), ID: management.Ptr(o.resource.ID)},
		TransactionID: management.Ptr(o.transactionID),
		CallDigest:    callDigest,
		CustomerID:    optional(o.customerID),
	}
	if o.explain {
		body.Explain = management.Ptr(true)
	}
	if appr := o.approval; appr != nil {
		digest := appr.DetailsDigest
		if digest == "" && appr.Details != nil {
			if digest, err = detailsDigest(appr.Details); err != nil {
				return nil, err
			}
		}
		body.Approval = &management.DecisionApproval{Summary: optional(appr.Summary), DetailsDigest: optional(digest)}
	}
	return body, nil
}

// decide sends the decision, retrying it while it is answered consume_busy:
// after each Retry-After, with the same transaction id, until ctx's
// deadline or BusyTimeout (pontive-spec 56 §6.1). The authorization half
// is decided again on each.
func (c *Client) decide(ctx context.Context, body *management.DecisionRequest) (*management.Decision, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(c.busyTimeout)
	}
	for attempt := 0; ; attempt++ {
		d, err := c.api.Transactions.Authorize(ctx, body, management.WithMaxRetries(0))
		var apiErr *management.APIError
		if err == nil || !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusTooManyRequests || apiErr.Code != codeConsumeBusy {
			return d, err
		}
		wait, ok := apiErr.RetryAfter()
		if !ok {
			wait = holds.Backoff(attempt)
		}
		if c.busyTimeout == 0 || time.Now().Add(wait).After(deadline) {
			return nil, err
		}
		if err := holds.Sleep(ctx, wait); err != nil {
			return nil, fmt.Errorf("%w; retrying it was abandoned: %w", apiErr, err)
		}
	}
}

// failure is a decision's error as this package answers it.
func (c *Client) failure(err error, payer holds.Payer) error {
	var apiErr *management.APIError
	if !errors.As(err, &apiErr) {
		return err
	}
	switch {
	case apiErr.Code == codeCustomerUnresolved:
		if payer.CustomerID != "" {
			return fmt.Errorf("%w: %w", ErrCustomerUnresolved, err)
		}
		return fmt.Errorf("%w: the token's organization has no Customer, or it names none; pass CustomerID: %w", ErrCustomerUnresolved, err)
	case apiErr.StatusCode == http.StatusServiceUnavailable && apiErr.Code == codeAuthorizationUnavailable:
		return &UnavailableError{Half: HalfAuthorization, Err: err}
	}
	return err
}

// payerOf is who pays for a decision: the caller's Customer, or the
// token's organization's.
func payerOf(p *resourceserver.Principal, customerID string) holds.Payer {
	if customerID != "" {
		return holds.Payer{CustomerID: customerID}
	}
	if p == nil {
		return holds.Payer{}
	}
	return holds.Payer{OrgID: p.OrgID}
}

// resolvable is ErrCustomerUnresolved for a payer billing cannot resolve:
// neither a Customer nor an organization.
func resolvable(p holds.Payer) error {
	if !p.Known() {
		return fmt.Errorf("%w: the token names no organization, and no CustomerID was passed", ErrCustomerUnresolved)
	}
	return nil
}

// missingScopes are the scopes the principal was not granted.
func missingScopes(p *resourceserver.Principal, scopes []string) []string {
	var missing []string
	for _, s := range scopes {
		if !slices.Contains(p.Scopes, s) {
			missing = append(missing, s)
		}
	}
	return missing
}

// insufficientScope is the 403 a token without a required scope gets, as
// the resource server's middleware answers it.
func insufficientScope(scopes, missing []string) *InsufficientScopeError {
	return &InsufficientScopeError{Missing: missing, BearerError: &resourceserver.BearerError{
		Status:          http.StatusForbidden,
		Code:            resourceserver.CodeInsufficientScope,
		WWWAuthenticate: `Bearer error="insufficient_scope", scope="` + strings.Join(scopes, " ") + `"`,
		Description:     "the token was not granted " + strings.Join(missing, ", "),
	}}
}

// detailsDigest is approval.Digest of an approval's details: details that
// hold JSON as received that does not decode, or that RFC 8785 refuses, are
// a *CallerError; any other value encoding/json refuses is the server's.
func detailsDigest(details any) (string, error) {
	raw, err := marshalReceived("Approval.Details", details, callerDetails)
	if err != nil {
		return "", err
	}
	digest, err := approval.DigestJSON(raw)
	if err != nil {
		return "", &CallerError{Message: callerDetailsCanonical, Err: fmt.Errorf("Approval.Details: %w", err)}
	}
	return digest, nil
}

// checkTransactionID refuses a transaction id the API would: empty,
// ErrTransactionIDRequired; longer than 128 characters, or not printable
// ASCII, a *CallerError, since the server reads it from the call.
func checkTransactionID(id string) error {
	if id == "" {
		return ErrTransactionIDRequired
	}
	if problem := transactionIDProblem(id); problem != nil {
		return &CallerError{Message: callerTransactionID, Err: fmt.Errorf("TransactionID: %w", problem)}
	}
	return nil
}

// transactionIDProblem is why the API would refuse a transaction id that
// is not empty, for the log; nil when it would take it.
func transactionIDProblem(id string) error {
	if len(id) > maxTransactionID {
		return fmt.Errorf("it is %d bytes, more than %d", len(id), maxTransactionID)
	}
	for i := 0; i < len(id); i++ {
		if b := id[i]; b < 0x20 || b > 0x7e {
			return fmt.Errorf("its byte %d is not printable ASCII", i)
		}
	}
	return nil
}

// optional leaves an empty string out of the request.
func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
