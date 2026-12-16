package decisions

import (
	"context"
	"errors"
	"fmt"
	"math"
	mrand "math/rand/v2"
	"net/http"
	"sync"
	"time"

	"github.com/pontivehq/pontive-go/billing"
	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourceserver"
)

// The background calls, a [BackgroundError]'s Op.
const (
	// OpSettle is a hold's settle; for a call let through while billing did
	// not answer, the hold made then settled.
	OpSettle = "settle"
	// OpRelease is a hold's release by its id.
	OpRelease = "release"
	// OpReleaseByTransaction is a release by transaction id: after a refusal
	// by authorization in hold mode, or of a hold made while billing did not
	// answer.
	OpReleaseByTransaction = "release_by_transaction"
	// OpConsume is the consume of a call let through while billing did not
	// answer, sent once billing answers.
	OpConsume = "consume"
)

// defaultHoldTTL is billing's, for a hold whose request named none.
const defaultHoldTTL = 10 * time.Minute

// maxRetryWait caps one wait between a background call's retries.
const maxRetryWait = time.Minute

// BackgroundError is a settle, a release or a usage event sent off the
// response path that failed: billing refused it, or it kept failing until
// the hold expired or Close's context ended. An unsettled hold expires and
// charges its held amounts.
type BackgroundError struct {
	// Op is OpSettle, OpRelease, OpReleaseByTransaction or OpConsume.
	Op string
	// HoldID is the hold's hold_… id, for a settle or a release by id.
	HoldID string
	// TransactionID is the call's.
	TransactionID string
	// Err is the last failure: a *management.APIError, a
	// *management.ConnectionError, a context's error, or, for a call let
	// through while billing did not answer, the *EntitlementRefusedError
	// billing answered once it did.
	Err error
}

func (e *BackgroundError) Error() string {
	what := e.Op
	switch {
	case e.HoldID != "":
		what += " of the hold " + e.HoldID
	case e.TransactionID != "":
		what += " of the transaction " + e.TransactionID
	}
	return fmt.Sprintf("decisions: the %s failed: %v", what, e.Err)
}

func (e *BackgroundError) Unwrap() error { return e.Err }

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

// Hold is an allowed hold-mode decision's hold: the call's worst case,
// held until it is settled, released or expires. Settle or Release it once
// the call has run or failed; both return at once and are sent in the
// background, retried by the hold's id until billing answers, the hold
// expires, or Close's context ends. A failure reaches Config.OnError. A
// hold neither settled nor released expires at its ExpiresAt and charges
// its held amounts. Safe for concurrent use.
type Hold struct {
	// Decision is the allowed decision that made the hold.
	Decision *Decision
	// ID is the hold's hold_… id; "" for a call let through while billing
	// did not answer (Decision.Unavailable), whose Settle holds the lines
	// and settles them once billing answers.
	ID string
	// TransactionID is the call's; the settled lines' usage events are
	// {TransactionID}:{n}, n the line's place in the hold, from 1.
	TransactionID string
	// Status is held; or settled or expired for a replay of a hold already
	// closed, which Settle and Release then cannot change.
	Status string
	// ExpiresAt is when the hold expires unsettled; zero when unknown.
	ExpiresAt time.Time
	// Lines are the lines as held.
	Lines []management.HoldLine
	// Replayed is true when the transaction id named a hold already made:
	// the earlier attempt's, answered again.
	Replayed bool
	// NearLimit is true when the hold would have been refused had each
	// estimated line been 1 + EstimateMargin times its quantity.
	NearLimit bool

	c         *Client
	principal *resourceserver.Principal
	payer     payer
	req       HoldRequest

	mu     sync.Mutex
	closed string // the Op that closed it
}

// newHold is the handle of an allowed hold-mode decision.
func (c *Client) newHold(p *resourceserver.Principal, req HoldRequest, payer payer, d *Decision) (*Hold, error) {
	res := d.EntitlementHold()
	if res == nil || res.Hold == nil || res.Hold.HoldID == "" {
		return nil, fmt.Errorf("decisions: the allowed decision %s names no hold", req.TransactionID)
	}
	h := &Hold{
		Decision: d, ID: res.Hold.HoldID, TransactionID: req.TransactionID, Status: res.Hold.Status,
		Lines: res.Hold.Lines, Replayed: res.Replayed, NearLimit: res.NearLimit,
		c: c, principal: p, payer: payer, req: req,
	}
	if res.Hold.ExpiresAt != nil {
		if t, err := time.Parse(time.RFC3339, *res.Hold.ExpiresAt); err == nil {
			h.ExpiresAt = t
		}
	}
	return h, nil
}

// offlineHold is the handle of a call let through while billing did not
// answer: no hold landed that the SDK knows of.
func (c *Client) offlineHold(p *resourceserver.Principal, req HoldRequest, payer payer, d *Decision) *Hold {
	lines := make([]management.HoldLine, len(req.Lines))
	for i, l := range req.Lines {
		lines[i] = management.HoldLine{Feature: l.Feature, Quantity: l.Quantity, EventType: l.EventType, Properties: l.Properties}
	}
	return &Hold{
		Decision: d, TransactionID: req.TransactionID, Status: "held", Lines: lines,
		c: c, principal: p, payer: payer, req: req,
	}
}

// close marks the hold closed by op, or says why it cannot be.
func (h *Hold) close(op string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case h.closed != "":
		return fmt.Errorf("%w: it was sent to %s", ErrHoldClosed, h.closed)
	case h.Status != "" && h.Status != "held":
		return fmt.Errorf("%w: it is %s", ErrHoldClosed, h.Status)
	}
	h.closed = op
	return nil
}

// Closed reports whether Settle or Release was called on the hold, or it
// was already closed when the decision replayed it.
func (h *Hold) Closed() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.closed != "" || (h.Status != "" && h.Status != "held")
}

// Settle records the call's actual usage, once, in the background: one
// usage event per line, attributed as the hold. A line may exceed what was
// held; a held feature left out records nothing. It returns at once, an
// error only for lines it refuses before sending (ErrInvalidRequest), a
// hold already settled or released (ErrHoldClosed), or ErrClosed.
//
// For a call let through while billing did not answer, Settle holds the
// request's lines under the transaction id once billing answers, attributed
// from the token as the decision would have, and settles that hold.
func (h *Hold) Settle(lines ...SettleLine) error {
	if len(lines) == 0 {
		return fmt.Errorf("%w: Settle needs a line; Release a hold whose call used nothing", ErrInvalidRequest)
	}
	body := &management.SettleHoldRequest{Lines: make([]management.SettleLineInput, len(lines))}
	for i, l := range lines {
		if l.Feature == "" || l.Quantity == "" {
			return fmt.Errorf("%w: each settle line needs a Feature and a Quantity", ErrInvalidRequest)
		}
		if h.place(l.Feature) == 0 {
			return fmt.Errorf("%w: the hold has no line for %s", ErrInvalidRequest, l.Feature)
		}
		in := management.SettleLineInput{Feature: management.Ptr(l.Feature), Quantity: management.Ptr(l.Quantity)}
		if len(l.Properties) > 0 {
			in.Properties = l.Properties
		}
		body.Lines[i] = in
	}
	if err := h.close(OpSettle); err != nil {
		return err
	}
	if h.ID == "" {
		return h.settleLater(body)
	}
	return h.c.background.run(h.until(), func(ctx context.Context) error {
		_, err := h.c.api.Billing.Entitlements.Holds.Settle(ctx, h.ID, body, management.WithMaxRetries(0))
		return err
	}, func(err error) error {
		return &BackgroundError{Op: OpSettle, HoldID: h.ID, TransactionID: h.TransactionID, Err: err}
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
// returns at once, an error only for a hold already settled or released
// (ErrHoldClosed), or ErrClosed.
func (h *Hold) Release() error {
	if err := h.close(OpRelease); err != nil {
		return err
	}
	if h.ID == "" {
		// Billing did not answer the decision; a hold may have landed all
		// the same.
		return h.c.releaseByTransaction(h.payer, h.TransactionID, h.req.TTL)
	}
	return h.c.background.run(h.until(), func(ctx context.Context) error {
		_, err := h.c.api.Billing.Entitlements.Holds.Release(ctx, h.ID, management.WithMaxRetries(0))
		return err
	}, func(err error) error {
		return &BackgroundError{Op: OpRelease, HoldID: h.ID, TransactionID: h.TransactionID, Err: err}
	})
}

// place is the feature's place among the hold's lines, from 1; 0 when the
// hold has none.
func (h *Hold) place(feature string) int {
	for i, l := range h.Lines {
		if l.Feature == feature {
			return i + 1
		}
	}
	return 0
}

// until is how long a settle or a release is worth retrying: until the
// hold expires, after which billing has charged it.
func (h *Hold) until() time.Time {
	if !h.ExpiresAt.IsZero() {
		return h.ExpiresAt
	}
	return time.Now().Add(ttlOr(h.req.TTL))
}

// settleLater holds and settles the lines of a call let through while
// billing did not answer, once it does. A retry holds again under the same
// transaction id, which replays the hold.
func (h *Hold) settleLater(body *management.SettleHoldRequest) error {
	hold := h.payer.hold(h.TransactionID)
	attribute(billing.AttributionOf(h.principal), &hold.Actor, &hold.OnBehalfOf, &hold.ThirdPartyClientID, &hold.Via)
	for _, l := range h.req.Lines {
		in := management.HoldLineInput{Feature: management.Ptr(l.Feature), Quantity: management.Ptr(l.Quantity), EventType: optional(l.EventType)}
		if l.Estimated {
			in.Estimated = management.Ptr(true)
		}
		if len(l.Properties) > 0 {
			in.Properties = l.Properties
		}
		hold.Lines = append(hold.Lines, in)
	}
	if h.req.TTL != 0 {
		hold.TTL = management.Ptr(int64(h.req.TTL / time.Second))
	}
	return h.c.background.run(time.Now().Add(ttlOr(h.req.TTL)), func(ctx context.Context) error {
		if err := h.payer.resolvable(); err != nil {
			return err
		}
		res, err := h.c.api.Billing.Entitlements.Holds.Create(ctx, hold, management.WithMaxRetries(0))
		if err != nil {
			return err
		}
		if !res.Allowed || res.Hold == nil {
			e := &EntitlementRefusedError{Reason: deref(res.Reason), Feature: deref(res.Feature), Limit: res.Limit}
			if e.Feature == "" {
				e.Feature = h.req.Lines[0].Feature
			}
			return e
		}
		if res.Replayed && res.Hold.Status == "settled" {
			return nil // an earlier attempt settled it
		}
		_, err = h.c.api.Billing.Entitlements.Holds.Settle(ctx, res.Hold.HoldID, body, management.WithMaxRetries(0))
		return err
	}, func(err error) error {
		return &BackgroundError{Op: OpSettle, TransactionID: h.TransactionID, Err: err}
	})
}

// consumeLater sends the consume of a consume-mode call let through while
// billing did not answer, once it does, under the call's transaction id,
// which replays a consume that did land.
func (c *Client) consumeLater(p *resourceserver.Principal, req ConsumeRequest, payer payer) {
	body := payer.consume(req.TransactionID)
	body.Feature, body.Quantity, body.EventType = management.Ptr(req.Feature), optional(req.Quantity), optional(req.EventType)
	if len(req.Properties) > 0 {
		body.Properties = req.Properties
	}
	attribute(billing.AttributionOf(p), &body.Actor, &body.OnBehalfOf, &body.ThirdPartyClientID, &body.Via)
	err := c.background.run(time.Now().Add(defaultHoldTTL), func(ctx context.Context) error {
		if err := payer.resolvable(); err != nil {
			return err
		}
		res, err := c.api.Billing.Entitlements.Consume(ctx, body, management.WithMaxRetries(0))
		if err != nil {
			return err
		}
		if !res.Allowed {
			return &EntitlementRefusedError{Reason: deref(res.Reason), Feature: req.Feature, Limit: res.Limit}
		}
		return nil
	}, func(err error) error {
		return &BackgroundError{Op: OpConsume, TransactionID: req.TransactionID, Err: err}
	})
	if err != nil {
		c.report(&BackgroundError{Op: OpConsume, TransactionID: req.TransactionID, Err: err})
	}
}

// attribute fills a request's attribution: who used, from the token, as
// the decision attributes it.
func attribute(a billing.Attribution, actor **management.ActorInput, onBehalfOf **management.ActorRefInput, client **string, via **management.ActorRefInput) {
	if a.Actor != nil {
		*actor = &management.ActorInput{Type: management.Ptr(string(a.Actor.Type)), ID: management.Ptr(a.Actor.ID), Instance: optional(a.Actor.Instance)}
	}
	ref := func(r *billing.ActorRef) *management.ActorRefInput {
		if r == nil {
			return nil
		}
		return &management.ActorRefInput{Type: management.Ptr(string(r.Type)), ID: management.Ptr(r.ID)}
	}
	*onBehalfOf, *client, *via = ref(a.OnBehalfOf), optional(a.ThirdPartyClientID), ref(a.Via)
}

// releaseByTransaction releases the transaction's hold in the background,
// naming the payer as the decision did; hold_not_found is nothing to
// release.
func (c *Client) releaseByTransaction(payer payer, transactionID string, ttl time.Duration) error {
	body := payer.release(transactionID)
	return c.background.run(time.Now().Add(ttlOr(ttl)), func(ctx context.Context) error {
		_, err := c.api.Billing.Entitlements.Holds.ReleaseByTransaction(ctx, body, management.WithMaxRetries(0))
		var apiErr *management.APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound && apiErr.Code == codeHoldNotFound {
			return nil
		}
		return err
	}, func(err error) error {
		return &BackgroundError{Op: OpReleaseByTransaction, TransactionID: transactionID, Err: err}
	})
}

func ttlOr(ttl time.Duration) time.Duration {
	if ttl > 0 {
		return ttl
	}
	return defaultHoldTTL
}

// background runs the calls sent off the response path, each retried until
// it succeeds, fails in a way a repeat would not fix, its deadline passes,
// or Close's context ends.
type background struct {
	c      *Client
	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	closed  bool
	pending int
	idle    chan struct{} // closed when pending falls to zero
}

func newBackground(c *Client) *background {
	b := &background{c: c, idle: make(chan struct{})}
	close(b.idle)
	b.ctx, b.cancel = context.WithCancel(context.Background())
	return b
}

// run starts call in the background; failed wraps what it reports.
func (b *background) run(until time.Time, call func(context.Context) error, failed func(error) error) error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return ErrClosed
	}
	if b.pending == 0 {
		b.idle = make(chan struct{})
	}
	b.pending++
	b.mu.Unlock()
	go func() {
		defer b.done()
		if err := b.retry(until, call); err != nil {
			b.c.report(failed(err))
		}
	}()
	return nil
}

func (b *background) done() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pending--; b.pending == 0 {
		close(b.idle)
	}
}

// retry calls call until it succeeds or fails in a way a repeat would not
// fix (a 4xx other than 408 and 429), waiting after each failure for its
// Retry-After or a backoff, until until passes or Close's context ends.
func (b *background) retry(until time.Time, call func(context.Context) error) error {
	for attempt := 0; ; attempt++ {
		err := call(b.ctx)
		if err == nil || !retryable(err) || b.ctx.Err() != nil {
			return err
		}
		wait := backoff(attempt)
		var apiErr *management.APIError
		if errors.As(err, &apiErr) {
			if d, ok := apiErr.RetryAfter(); ok {
				wait = min(d, maxRetryWait)
			}
		}
		if time.Now().Add(wait).After(until) {
			return err
		}
		if sleepErr := sleep(b.ctx, wait); sleepErr != nil {
			return fmt.Errorf("%w; retrying it was abandoned: %w", err, sleepErr)
		}
	}
}

// wait waits until nothing is pending, or ctx ends.
func (b *background) wait(ctx context.Context) error {
	b.mu.Lock()
	idle := b.idle
	b.mu.Unlock()
	select {
	case <-idle:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// close stops taking calls and waits for the pending ones; when ctx ends
// first, they are abandoned and report their failure.
func (b *background) close(ctx context.Context) error {
	b.mu.Lock()
	b.closed = true
	b.mu.Unlock()
	if err := b.wait(ctx); err != nil {
		b.cancel()
		_ = b.wait(context.Background())
		return fmt.Errorf("decisions: closed before every settle and release was sent: %w", err)
	}
	b.cancel()
	return nil
}

// retryable reports whether a repeat could succeed: a 408, a 429, a 5xx or
// a network failure.
func retryable(err error) bool {
	var apiErr *management.APIError
	if errors.As(err, &apiErr) {
		s := apiErr.StatusCode
		return s == http.StatusRequestTimeout || s == http.StatusTooManyRequests || s >= http.StatusInternalServerError
	}
	var connErr *management.ConnectionError
	return errors.As(err, &connErr)
}

// backoff waits 0.5s doubling per attempt, at most 8s, with jitter.
func backoff(attempt int) time.Duration {
	d := math.Min(0.5*math.Pow(2, float64(attempt)), 8)
	jitter := 0.75 + mrand.Float64()*0.5 //nolint:gosec // jitter, not a secret
	return time.Duration(d * jitter * float64(time.Second))
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
