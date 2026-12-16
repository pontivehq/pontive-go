package billing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/pontivehq/pontive-go/internal/holds"
	"github.com/pontivehq/pontive-go/management"
)

// A hold's bounds (pontive-spec 57 §7.5).
const (
	maxHoldLines = 10
	minHoldTTL   = 30 * time.Second
	maxHoldTTL   = time.Hour
	// defaultHoldTTL is billing's, for a hold whose request named none.
	defaultHoldTTL = 10 * time.Minute
)

// The background calls, a [HoldError]'s Op.
const (
	// OpSettle is a hold's settle; for a hold made while billing did not
	// answer, its lines recorded by record-only consumes once it does, then
	// the release by transaction id of a hold that may have landed.
	OpSettle = "settle"
	// OpRelease is a hold's release by its id.
	OpRelease = "release"
	// OpReleaseByTransaction is the release, by transaction id, of a hold
	// made while billing did not answer.
	OpReleaseByTransaction = "release_by_transaction"
)

var (
	// ErrUnavailable matches an *UnavailableError: billing did not answer a
	// hold, and its features' on_unavailable, as this process last saw it,
	// did not let the call go ahead.
	ErrUnavailable = errors.New("billing: entitlement_unavailable")
	// ErrHoldClosed is a settle or a release of a hold this handle already
	// settled or released, or that was already closed when it was replayed.
	ErrHoldClosed = errors.New("billing: the hold is already settled or released")
)

// HoldLine is one line of a hold: a metered feature and the most a call can
// use of it.
type HoldLine struct {
	// Feature is the metered feature's key. Required.
	Feature string
	// Quantity is the line's worst case, a decimal above zero. Required.
	Quantity string
	// EventType is the line's usage event type; required when the feature's
	// meter has several.
	EventType string
	// Properties are the line's usage event properties.
	Properties map[string]any
	// Estimated marks Quantity as an estimate, which NearLimit weighs at the
	// request's EstimateMargin.
	Estimated bool
}

// HoldRequest holds the worst case of a call priced only after it runs,
// such as an LLM call, before it runs (pontive-spec 39, Holds; 57 §7.5).
// Every line is held, or none.
type HoldRequest struct {
	// Lines are the call's worst case, 1 to 10, decided together. Required.
	Lines []HoldLine
	// TransactionID is the call's, the same on every retry of it: a hold
	// repeated with it while held answers the same hold (Replayed), or with
	// other lines re-decides it in place; after a release it is free. The
	// settled lines' usage events are {TransactionID}:{n}, n the line's
	// place from 1. Required.
	TransactionID string
	// TTL is how long the hold lives unsettled before it expires and charges
	// its held amounts, 30 seconds to an hour, in whole seconds. Billing's
	// default, 10 minutes, when zero.
	TTL time.Duration
	// EstimateMargin, a decimal at or above zero, makes an allowed hold
	// answer NearLimit when it would have been refused had each Estimated
	// line been 1 + EstimateMargin times its quantity.
	EstimateMargin string
}

// SettleLine is one line of a settle: a held feature's actual usage.
type SettleLine struct {
	// Feature is a feature the hold has. Required.
	Feature string
	// Quantity is the usage, a decimal above zero; it may exceed what was
	// held, and is recorded as reported. Required.
	Quantity string
	// Properties are merged over the held line's.
	Properties map[string]any
}

// Hold is a hold's answer: allowed, with its lines held until it is
// settled, released or expires, or refused, holding nothing. A refusal is
// not an error. Settle or Release an allowed hold once the call has run or
// failed: both return at once and are sent in the background, retried by
// the hold's id until billing answers, the hold expires, or Close's context
// ends; a failure reaches Config.OnError as a *HoldError. A hold neither
// settled nor released expires at its ExpiresAt and charges its held
// amounts. Safe for concurrent use.
type Hold struct {
	// Allowed is true when every line is held.
	Allowed bool
	// Reason is why it was refused, one of management's Reason* constants;
	// "" when allowed.
	Reason string
	// Feature is the refusing line's feature.
	Feature string
	// Limit is the refusing line's limit as it came: the actor limit that
	// refused on actor_limit_reached, the metered feature's otherwise; read
	// it with ActorLimitReached and MeteredLimit.
	Limit json.RawMessage
	// NearLimit is true when an allowed hold would have been refused had
	// each estimated line been 1 + EstimateMargin times its quantity.
	NearLimit bool
	// Replayed is true when the transaction id named a hold already made,
	// answered again.
	Replayed bool
	// Warnings list attribution billing dropped (invalid_actor).
	Warnings []management.SchemaIssue
	// Unavailable is true when billing did not answer and every line's
	// feature's on_unavailable, as this process last saw it for the payer,
	// is allow (pontive-spec 56 §5.8): the call may go ahead, ID is "", and
	// Settle records the usage once billing answers, by record-only
	// consumes under the ids a settle would give its events, then releases
	// a hold that may have landed by the transaction id.
	Unavailable bool
	// ID is the hold's hold_… id; "" when refused or Unavailable.
	ID string
	// TransactionID is the request's.
	TransactionID string
	// Status is held; settled or expired for a replay of a hold already
	// closed, which Settle and Release then cannot change; "" when refused.
	Status string
	// ExpiresAt is when the hold expires unsettled; zero when unknown.
	ExpiresAt time.Time
	// Lines are the lines as held.
	Lines []management.HoldLine

	c           *Client
	payer       holds.Payer
	attribution holds.Attribution
	req         HoldRequest

	mu     sync.Mutex
	closed string          // the Op that closed it
	done   <-chan struct{} // the background settle's or release's
}

// HoldError is a settle or a release sent off the response path that
// failed: billing refused it, or it kept failing until the hold expired or
// Close's context ended. An unsettled hold expires and charges its held
// amounts.
type HoldError struct {
	// Op is OpSettle, OpRelease or OpReleaseByTransaction.
	Op string
	// HoldID is the hold's hold_… id; "" for a hold made while billing did
	// not answer.
	HoldID string
	// TransactionID is the hold's.
	TransactionID string
	// Err is the last failure: a *management.APIError, a
	// *management.ConnectionError or a context's error. A settle of a hold
	// made while billing did not answer joins the failure of each line
	// billing refused, all the others recorded.
	Err error
}

func (e *HoldError) Error() string {
	what := e.Op
	switch {
	case e.HoldID != "":
		what += " of the hold " + e.HoldID
	case e.TransactionID != "":
		what += " of the transaction " + e.TransactionID
	}
	return fmt.Sprintf("billing: the %s failed: %v", what, e.Err)
}

func (e *HoldError) Unwrap() error { return e.Err }

// UnavailableError is a hold billing did not answer, a network failure or
// a 5xx after the retries, that its features' on_unavailable did not let
// through: a feature last seen deny, or never seen by this process for the
// payer (pontive-spec 56 §5.8). It matches ErrUnavailable.
type UnavailableError struct {
	// Feature is the first line's feature that did not allow it.
	Feature string
	// OnUnavailable is the feature's on_unavailable as last seen: deny, or
	// "" when never seen.
	OnUnavailable string
	// Err is the hold's failure.
	Err error
}

func (e *UnavailableError) Error() string {
	seen := "never seen while billing answered"
	if e.OnUnavailable != "" {
		seen = "on_unavailable " + e.OnUnavailable
	}
	return fmt.Sprintf("billing: the hold was not answered, and %s is %s: %v", e.Feature, seen, e.Err)
}

func (e *UnavailableError) Unwrap() error { return e.Err }

// Is matches ErrUnavailable.
func (e *UnavailableError) Is(target error) bool { return target == ErrUnavailable }

// Hold holds a call's worst case for the principal's Customer before the
// call, naming who would use as Consume does (POST
// /v1/entitlements/holds): every line is held, or none. A refusal is an
// answer with Allowed false and a Reason, not an error; nothing is held.
// Billing's answer is retried after a 429 consume_busy, a 5xx or a network
// failure, as a consume is, with the same transaction id.
//
// When billing does not answer after the retries, each line's feature's
// on_unavailable decides, as this process last saw it in a hold's answer
// for the payer: when all are allow the answer is Allowed and Unavailable,
// otherwise an *UnavailableError. It answers ErrCustomerUnresolved when no
// Customer pays, as Consume does.
func (t *TokenEntitlements) Hold(ctx context.Context, req HoldRequest) (*Hold, error) {
	switch {
	case len(req.Lines) == 0 || len(req.Lines) > maxHoldLines:
		return nil, fmt.Errorf("%w: Lines needs 1 to %d lines", ErrInvalidRequest, maxHoldLines)
	case req.TTL != 0 && (req.TTL < minHoldTTL || req.TTL > maxHoldTTL || req.TTL%time.Second != 0):
		return nil, fmt.Errorf("%w: TTL is %s to %s, in whole seconds", ErrInvalidRequest, minHoldTTL, maxHoldTTL)
	}
	if err := checkTransactionID(req.TransactionID); err != nil {
		return nil, err
	}
	lines, features, err := holdLines(req.Lines)
	if err != nil {
		return nil, err
	}
	customerID, subject, err := t.token.payer()
	if err != nil {
		return nil, err
	}
	a := t.token.attribution
	body := &management.CreateHoldRequest{
		CustomerID:     customerID,
		Subject:        subject,
		TransactionID:  management.Ptr(req.TransactionID),
		Lines:          lines,
		EstimateMargin: optional(req.EstimateMargin),
	}
	if req.TTL != 0 {
		body.TTL = management.Ptr(int64(req.TTL / time.Second))
	}
	attribution := a.inputs()
	attribution.OnHold(body)
	payer := holds.Payer{CustomerID: t.token.customerID, OrgID: t.token.orgID}

	var res *management.CreateHoldResponse
	err = t.c.retry(ctx, func() error {
		var err error
		res, err = t.c.api.Billing.Entitlements.Holds.Create(ctx, body, management.WithMaxRetries(0))
		return err
	})
	h := &Hold{TransactionID: req.TransactionID, c: t.c, payer: payer, attribution: attribution, req: req}
	if err != nil {
		if ctx.Err() == nil && unanswered(err) {
			if f, v, ok := t.c.memory.Refusing(payer, features); !ok {
				return nil, &UnavailableError{Feature: f, OnUnavailable: v, Err: err}
			}
			h.Allowed, h.Unavailable, h.Status = true, true, "held"
			for _, l := range req.Lines {
				h.Lines = append(h.Lines, management.HoldLine{Feature: l.Feature, Quantity: l.Quantity, EventType: l.EventType, Properties: l.Properties})
			}
			return h, nil
		}
		return nil, t.token.unresolved(err)
	}
	t.c.memory.LearnHold(payer, res, features)
	h.Allowed, h.NearLimit, h.Replayed, h.Warnings = res.Allowed, res.NearLimit, res.Replayed, res.Warnings
	if !res.Allowed || res.Hold == nil {
		h.Allowed, h.Reason, h.Feature, h.Limit = false, deref(res.Reason), deref(res.Feature), res.Limit
		return h, nil
	}
	h.ID, h.Status, h.Lines = res.Hold.HoldID, res.Hold.Status, res.Hold.Lines
	if res.Hold.ExpiresAt != nil {
		if at, err := time.Parse(time.RFC3339, *res.Hold.ExpiresAt); err == nil {
			h.ExpiresAt = at
		}
	}
	return h, nil
}

// holdLines are the request's lines as billing takes them, and their
// features.
func holdLines(in []HoldLine) ([]management.HoldLineInput, []string, error) {
	lines := make([]management.HoldLineInput, len(in))
	features := make([]string, len(in))
	for i, l := range in {
		if l.Feature == "" || l.Quantity == "" {
			return nil, nil, fmt.Errorf("%w: each line needs a Feature and a Quantity", ErrInvalidRequest)
		}
		line := management.HoldLineInput{Feature: management.Ptr(l.Feature), Quantity: management.Ptr(l.Quantity), EventType: optional(l.EventType)}
		if l.Estimated {
			line.Estimated = management.Ptr(true)
		}
		if len(l.Properties) > 0 {
			line.Properties = l.Properties
		}
		lines[i], features[i] = line, l.Feature
	}
	return lines, features, nil
}

// unanswered reports whether billing did not answer: a network failure or
// a 5xx, a deadline included (pontive-spec 56 §5.8).
func unanswered(err error) bool {
	var apiErr *management.APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode >= http.StatusInternalServerError
	}
	var connErr *management.ConnectionError
	return errors.As(err, &connErr)
}

// ActorLimitReached is the actor limit that refused, on
// actor_limit_reached; nil otherwise.
func (h *Hold) ActorLimitReached() *management.ActorLimitReached {
	r := management.CheckEntitlementResponse{Reason: &h.Reason, Limit: h.Limit}
	return r.ActorLimitReached()
}

// MeteredLimit is the refusing line's metered limit as read, when the
// reason is not an actor limit's; nil otherwise.
func (h *Hold) MeteredLimit() *management.MeteredEntitlement {
	r := management.CheckEntitlementResponse{Reason: &h.Reason, Limit: h.Limit}
	return r.MeteredLimit()
}

// Settle records the call's actual usage, once, in the background: one
// usage event per line, attributed as the hold. A line may exceed what was
// held; a held feature left out records nothing. It returns at once, an
// error only for lines it refuses before sending (ErrInvalidRequest), a
// hold refused or already closed (ErrHoldClosed), or ErrClosed.
//
// For a hold made while billing did not answer (Unavailable), Settle
// records the lines once billing answers, attributed as the hold: one
// record-only consume per line above zero, which records without deciding,
// under {TransactionID}:{n}, n the place of the held line a settle would
// give it, with that held line's event type and properties and the line's
// own merged over them. A settle or an expiry of a hold that did land
// records each such line once, answering the event already stored. Once
// every line is recorded, the hold that may have landed is released by the
// transaction id; when billing refused a line, it is left to expire. A
// line the hold has none left for is ErrInvalidRequest, and nothing is
// sent.
func (h *Hold) Settle(lines ...SettleLine) error {
	if len(lines) == 0 {
		return fmt.Errorf("%w: Settle needs a line; Release a hold whose call used nothing", ErrInvalidRequest)
	}
	body := &management.SettleHoldRequest{Lines: make([]management.SettleLineInput, len(lines))}
	for i, l := range lines {
		if l.Feature == "" || l.Quantity == "" {
			return fmt.Errorf("%w: each settle line needs a Feature and a Quantity", ErrInvalidRequest)
		}
		if !h.has(l.Feature) {
			return fmt.Errorf("%w: the hold has no line for %s", ErrInvalidRequest, l.Feature)
		}
		in := management.SettleLineInput{Feature: management.Ptr(l.Feature), Quantity: management.Ptr(l.Quantity)}
		if len(l.Properties) > 0 {
			in.Properties = l.Properties
		}
		body.Lines[i] = in
	}
	var late *holds.SettleWrite
	if h.Unavailable {
		held := make([]holds.Line, len(h.req.Lines))
		for i, l := range h.req.Lines {
			held[i] = holds.Line{Feature: l.Feature, Quantity: l.Quantity, EventType: l.EventType, Properties: l.Properties}
		}
		settled := make([]holds.Line, len(lines))
		for i, l := range lines {
			settled[i] = holds.Line{Feature: l.Feature, Quantity: l.Quantity, Properties: l.Properties}
		}
		w, err := holds.Late{API: h.c.api, Payer: h.payer, Attribution: h.attribution, TransactionID: h.TransactionID}.Settle(held, settled)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidRequest, err)
		}
		late = w
	}
	if err := h.close(OpSettle); err != nil {
		return err
	}
	if late != nil {
		return h.run(OpSettle, time.Now().Add(ttlOr(h.req.TTL)), late.Attempt)
	}
	return h.run(OpSettle, h.until(), func(ctx context.Context) error {
		return holds.Settle(ctx, h.c.api, h.ID, body)
	})
}

// SettleHeld settles the hold at its held lines: the worst case, charged
// now rather than at expiry, for a call that ran and reported no usage.
func (h *Hold) SettleHeld() error {
	lines := make([]SettleLine, 0, len(h.Lines))
	for _, l := range h.Lines {
		lines = append(lines, SettleLine{Feature: l.Feature, Quantity: l.Quantity})
	}
	return h.Settle(lines...)
}

// Release releases the hold of a call that did not run, in the background:
// it records nothing and frees what was held and the transaction id. It
// returns at once, an error only for a hold refused or already closed
// (ErrHoldClosed), or ErrClosed. For a hold made while billing did not
// answer, it releases the transaction's hold by its transaction id, since
// one may have landed.
func (h *Hold) Release() error {
	if err := h.close(OpRelease); err != nil {
		return err
	}
	if h.Unavailable {
		body := h.payer.Release(h.TransactionID)
		return h.run(OpReleaseByTransaction, time.Now().Add(ttlOr(h.req.TTL)), func(ctx context.Context) error {
			return holds.ReleaseByTransaction(ctx, h.c.api, body)
		})
	}
	return h.run(OpRelease, h.until(), func(ctx context.Context) error {
		return holds.Release(ctx, h.c.api, h.ID)
	})
}

// ReleaseHold releases, in the background, the principal's hold under
// transactionID, if there is one: after a Hold that ended without billing's
// answer, by a network failure, a 5xx or its context, which may have landed
// all the same and would otherwise expire and charge its held amounts. It
// returns at once, with a channel closed once the release is delivered or
// given up, and an error only for an invalid id, an unresolved payer or
// ErrClosed; a failure reaches Config.OnError as a *HoldError. Hold again
// under the same id only once done is closed, or the release may free the
// new hold.
func (t *TokenEntitlements) ReleaseHold(transactionID string) (done <-chan struct{}, err error) {
	if err := checkTransactionID(transactionID); err != nil {
		return nil, err
	}
	payer := holds.Payer{CustomerID: t.token.customerID, OrgID: t.token.orgID}
	if !payer.Known() {
		return nil, fmt.Errorf("%w: the token names no organization; pass TokenOptions.CustomerID", ErrCustomerUnresolved)
	}
	body := payer.Release(transactionID)
	return t.c.queue.Run(time.Now().Add(defaultHoldTTL), func(ctx context.Context) error {
		return holds.ReleaseByTransaction(ctx, t.c.api, body)
	}, func(err error) error {
		return &HoldError{Op: OpReleaseByTransaction, TransactionID: transactionID, Err: err}
	})
}

// Closed reports whether Settle or Release was called on the hold, or it
// was refused, or already closed when it was replayed.
func (h *Hold) Closed() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.closed != "" || !h.Allowed || h.Status != "held"
}

// Done is closed once the settle or the release sent in the background is
// delivered or given up; nil until Settle or Release is called.
func (h *Hold) Done() <-chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.done
}

// close marks the hold closed by op, or says why it cannot be.
func (h *Hold) close(op string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case !h.Allowed:
		return fmt.Errorf("%w: it was refused, and holds nothing", ErrHoldClosed)
	case h.closed != "":
		return fmt.Errorf("%w: it was sent to %s", ErrHoldClosed, h.closed)
	case h.Status != "held":
		return fmt.Errorf("%w: it is %s", ErrHoldClosed, h.Status)
	}
	h.closed = op
	return nil
}

// run sends call in the background.
func (h *Hold) run(op string, until time.Time, call func(context.Context) error) error {
	holdID := h.ID
	done, err := h.c.queue.Run(until, call, func(err error) error {
		return &HoldError{Op: op, HoldID: holdID, TransactionID: h.TransactionID, Err: err}
	})
	h.mu.Lock()
	defer h.mu.Unlock()
	if err != nil {
		h.closed = "" // nothing was sent
		return err
	}
	h.done = done
	return nil
}

// has reports whether the hold has a line for feature.
func (h *Hold) has(feature string) bool {
	for _, l := range h.Lines {
		if l.Feature == feature {
			return true
		}
	}
	return false
}

// until is how long a settle or a release is worth retrying: until the
// hold expires, after which billing has charged it.
func (h *Hold) until() time.Time {
	if !h.ExpiresAt.IsZero() {
		return h.ExpiresAt
	}
	return time.Now().Add(ttlOr(h.req.TTL))
}

func ttlOr(ttl time.Duration) time.Duration {
	if ttl > 0 {
		return ttl
	}
	return defaultHoldTTL
}

// inputs is the attribution as billing's requests take it.
func (a Attribution) inputs() holds.Attribution {
	return holds.Attribution{
		Actor:              a.Actor.input(),
		OnBehalfOf:         a.OnBehalfOf.input(),
		ThirdPartyClientID: optional(a.ThirdPartyClientID),
		Via:                a.Via.input(),
	}
}
