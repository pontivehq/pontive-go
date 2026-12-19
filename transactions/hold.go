package transactions

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/pontivehq/pontive-go/billing"
	"github.com/pontivehq/pontive-go/internal/holds"
	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourceserver"
)

// The background calls, a [BackgroundError]'s Op.
const (
	// OpSettle is a hold's settle; for a call let through while billing did
	// not answer, its lines recorded by record-only consumes, then the
	// release by transaction id of a hold that may have landed.
	OpSettle = "settle"
	// OpRelease is a hold's release by its id.
	OpRelease = "release"
	// OpReleaseByTransaction is a release by transaction id: after a refusal
	// by authorization in hold mode, or of a hold made while billing did not
	// answer.
	OpReleaseByTransaction = "release_by_transaction"
	// OpConsume is the record-only consume of a call let through while
	// billing did not answer, sent once billing answers.
	OpConsume = "consume"
)

// defaultHoldTTL is billing's, for a hold whose request named none.
const defaultHoldTTL = 10 * time.Minute

// BackgroundError is a settle, a release or a usage record sent off the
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
	// *management.ConnectionError or a context's error. A settle of a call
	// let through while billing did not answer joins the failure of each
	// line billing refused, all the others recorded.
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
	return fmt.Sprintf("transactions: the %s failed: %v", what, e.Err)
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
	// did not answer (Decision.Unavailable), whose Settle records the lines
	// once billing answers.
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

	c          *Client
	principal  *resourceserver.Principal
	payer      holds.Payer
	req        HoldRequest
	callDigest string

	mu     sync.Mutex
	closed string // the Op that closed it
}

// newHold is the handle of an allowed hold-mode decision.
func (c *Client) newHold(p *resourceserver.Principal, req HoldRequest, payer holds.Payer, callDigest string, d *Decision) (*Hold, error) {
	res := d.EntitlementHold()
	if res == nil || res.Hold == nil || res.Hold.HoldID == "" {
		return nil, fmt.Errorf("transactions: the allowed decision %s names no hold", req.TransactionID)
	}
	h := &Hold{
		Decision: d, ID: res.Hold.HoldID, TransactionID: req.TransactionID, Status: res.Hold.Status,
		Lines: res.Hold.Lines, Replayed: res.Replayed, NearLimit: res.NearLimit,
		c: c, principal: p, payer: payer, req: req, callDigest: callDigest,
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
func (c *Client) offlineHold(p *resourceserver.Principal, req HoldRequest, payer holds.Payer, callDigest string, d *Decision) *Hold {
	lines := make([]management.HoldLine, len(req.Lines))
	for i, l := range req.Lines {
		lines[i] = management.HoldLine{Feature: l.Feature, Quantity: l.Quantity, EventType: l.EventType, Properties: l.Properties}
	}
	return &Hold{
		Decision: d, TransactionID: req.TransactionID, Status: "held", Lines: lines,
		c: c, principal: p, payer: payer, req: req, callDigest: callDigest,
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
// For a call let through while billing did not answer, Settle records the
// lines once billing answers, attributed from the token as the decision
// would have: one record-only consume per line above zero, which records
// without deciding, under {TransactionID}:{n}, n the place of the held line
// a settle would give it, with that held line's event type and properties
// and the line's own merged over them, and the call's digest, which billing
// compares with the one the hold kept. A settle or an expiry of
// a hold that did land records each such line once, answering the event
// already stored. Once every line is recorded, the hold that may have
// landed is released by the transaction id; when billing refused a line,
// it is left to expire. A line the hold has none left for is
// ErrInvalidRequest, and nothing is sent.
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
	var late *holds.SettleWrite
	if h.ID == "" {
		w, err := h.planLate(lines)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidRequest, err)
		}
		late = w
	}
	if err := h.close(OpSettle); err != nil {
		return err
	}
	if late != nil {
		return h.settleLater(late)
	}
	return h.c.run(h.until(), func(ctx context.Context) error {
		return holds.Settle(ctx, h.c.api, h.ID, body)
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
	return h.c.run(h.until(), func(ctx context.Context) error {
		return holds.Release(ctx, h.c.api, h.ID)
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

// planLate plans the record of the settle lines of a call let through
// while billing did not answer, by the shared late write.
func (h *Hold) planLate(lines []SettleLine) (*holds.SettleWrite, error) {
	held := make([]holds.Line, len(h.req.Lines))
	for i, l := range h.req.Lines {
		held[i] = holds.Line{Feature: l.Feature, Quantity: l.Quantity, EventType: l.EventType, Properties: l.Properties}
	}
	settled := make([]holds.Line, len(lines))
	for i, l := range lines {
		settled[i] = holds.Line{Feature: l.Feature, Quantity: l.Quantity, Properties: l.Properties}
	}
	late := holds.Late{API: h.c.api, Payer: h.payer, Attribution: attribution(h.principal), TransactionID: h.TransactionID, CallDigest: h.callDigest}
	return late.Settle(held, settled)
}

// settleLater records the settle lines of a call let through while billing
// did not answer, once it does: one record-only consume per line above
// zero, under the id the hold's settle would have given its event, then
// the release by transaction id of a hold that may have landed.
func (h *Hold) settleLater(late *holds.SettleWrite) error {
	return h.c.runLate(time.Now().Add(ttlOr(h.req.TTL)), func(ctx context.Context) error {
		if err := resolvable(h.payer); err != nil {
			return err
		}
		return late.Attempt(ctx)
	}, func(err error) error {
		return &BackgroundError{Op: OpSettle, TransactionID: h.TransactionID, Err: err}
	})
}

// consumeLater records the usage of a consume-mode call let through while
// billing did not answer, once it does, by the shared late write: one
// record-only consume under the call's transaction id, with its call
// digest, which billing compares with a consume that did land.
func (c *Client) consumeLater(p *resourceserver.Principal, req ConsumeRequest, payer holds.Payer, callDigest string) {
	line := holds.Line{Feature: req.Feature, Quantity: req.Quantity, EventType: req.EventType, Properties: req.Properties}
	late := holds.Late{API: c.api, Payer: payer, Attribution: attribution(p), TransactionID: req.TransactionID, CallDigest: callDigest}
	err := c.runLate(time.Now().Add(defaultHoldTTL), func(ctx context.Context) error {
		if err := resolvable(payer); err != nil {
			return err
		}
		return late.Consume(ctx, line)
	}, func(err error) error {
		return &BackgroundError{Op: OpConsume, TransactionID: req.TransactionID, Err: err}
	})
	if err != nil {
		c.report(&BackgroundError{Op: OpConsume, TransactionID: req.TransactionID, Err: err})
	}
}

// attribution is who used, from the token, as the decision attributes it.
func attribution(p *resourceserver.Principal) holds.Attribution {
	a := billing.AttributionOf(p)
	var out holds.Attribution
	if a.Actor != nil {
		out.Actor = &management.ActorInput{Type: management.Ptr(string(a.Actor.Type)), ID: management.Ptr(a.Actor.ID), Instance: optional(a.Actor.Instance)}
	}
	ref := func(r *billing.ActorRef) *management.ActorRefInput {
		if r == nil {
			return nil
		}
		return &management.ActorRefInput{Type: management.Ptr(string(r.Type)), ID: management.Ptr(r.ID)}
	}
	out.OnBehalfOf, out.ThirdPartyClientID, out.Via = ref(a.OnBehalfOf), optional(a.ThirdPartyClientID), ref(a.Via)
	return out
}

// releaseByTransaction releases the transaction's hold in the background,
// naming the payer as the decision did; hold_not_found is nothing to
// release.
func (c *Client) releaseByTransaction(payer holds.Payer, transactionID string, ttl time.Duration) error {
	body := payer.Release(transactionID)
	return c.run(time.Now().Add(ttlOr(ttl)), func(ctx context.Context) error {
		return holds.ReleaseByTransaction(ctx, c.api, body)
	}, func(err error) error {
		return &BackgroundError{Op: OpReleaseByTransaction, TransactionID: transactionID, Err: err}
	})
}

// run sends call in the background, off the response path.
func (c *Client) run(until time.Time, call func(context.Context) error, failed func(error) error) error {
	_, err := c.queue.Run(until, call, failed)
	return err
}

// runLate sends a late write as run does, counted in PendingLateWrites from
// now until billing records it or it is given up, before it is reported.
func (c *Client) runLate(until time.Time, call func(context.Context) error, failed func(error) error) error {
	c.late.Add(1)
	err := c.run(until, func(ctx context.Context) error {
		err := call(ctx)
		if err == nil {
			c.late.Add(-1)
		}
		return err
	}, func(err error) error {
		c.late.Add(-1)
		return failed(err)
	})
	if err != nil {
		c.late.Add(-1)
	}
	return err
}

func ttlOr(ttl time.Duration) time.Duration {
	if ttl > 0 {
		return ttl
	}
	return defaultHoldTTL
}
