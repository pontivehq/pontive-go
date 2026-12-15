package billing

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourceserver"
)

// maxTransactionID is the longest transaction id the ingest host takes.
const maxTransactionID = 128

// Usage sends usage events to the ingest host, in batches.
type Usage struct{ c *Client }

// Event is one usage event (pontive-spec 33, Usage event).
type Event struct {
	// TransactionID is your id for the event, fixed when the usage happens
	// and the same each time it is sent: two events with one transaction id
	// are one event. Required, 1 to 128 printable ASCII characters. The SDK
	// never generates one.
	TransactionID string
	// CustomerID is the cus_… id of the Customer the event bills. Required
	// for Usage.Track; FromToken fills it, so leave it empty there.
	CustomerID string
	// EventType is the event type's key, such as llm_completion. Required.
	EventType string
	// Timestamp is when the usage happened; the time Track is called when
	// zero. Set it when you may track the same transaction id again, since
	// a resent event must match the first.
	Timestamp time.Time
	// Properties are the event's properties: strings, numbers and booleans,
	// up to 100.
	Properties map[string]any
	// Attribution is who used. Usage.Track sends it as you assert it, for an
	// external actor say; FromToken fills it from the token, so leave it zero
	// there.
	Attribution Attribution
}

// queued is a tracked event waiting for its batch: the event as it will be
// sent, its properties encoded when it was tracked, and when that was.
type queued struct {
	event      Event
	properties json.RawMessage
	at         time.Time
}

func (q queued) input() management.SentUsageEventInput {
	ev := q.event
	in := management.SentUsageEventInput{
		TransactionID:      management.Ptr(ev.TransactionID),
		CustomerID:         management.Ptr(ev.CustomerID),
		EventType:          management.Ptr(ev.EventType),
		Timestamp:          management.Value(ev.Timestamp.UTC().Format(time.RFC3339Nano)),
		Actor:              ev.Attribution.Actor.input(),
		OnBehalfOf:         ev.Attribution.OnBehalfOf.input(),
		ThirdPartyClientID: nullable(ev.Attribution.ThirdPartyClientID),
		Via:                ev.Attribution.Via.input(),
	}
	if q.properties != nil {
		in.Properties = q.properties
	}
	return in
}

// Track queues an event that names its Customer, and returns: the event is
// sent in a batch (Config.BatchSize, Config.FlushInterval), and a failure to
// deliver it is reported to Config.OnError. It returns an error only for an
// event that is never sent: one missing a required field, ErrQueueFull, or
// ErrClosed.
func (u *Usage) Track(ctx context.Context, ev Event) error {
	if ev.CustomerID == "" {
		return fmt.Errorf("%w: CustomerID is required; to bill the caller's organization, use FromToken", ErrInvalidRequest)
	}
	q, err := ready(ev)
	if err != nil {
		return err
	}
	return u.c.batcher.add(q)
}

// FromToken attributes usage to the principal the resource server verified,
// and bills it to the Customer opts name, else to the token's organization's
// (AttributionOf, TokenOptions). It takes the principal, never a raw token.
func (u *Usage) FromToken(p *resourceserver.Principal, opts ...TokenOptions) *TokenUsage {
	return &TokenUsage{c: u.c, token: newFromToken(p, opts)}
}

// TokenUsage sends usage for one verified principal.
type TokenUsage struct {
	c     *Client
	token fromToken
}

// Attribution is who the principal's usage is attributed to.
func (t *TokenUsage) Attribution() Attribution { return t.token.attribution }

// Customer is the cus_… id of the Customer the principal's usage bills, or
// ErrCustomerUnresolved.
func (t *TokenUsage) Customer(ctx context.Context) (string, error) {
	return t.token.customer(ctx, t.c)
}

// Track queues an event for the principal, its Customer and attribution
// filled from the token, as Usage.Track does. It answers
// ErrCustomerUnresolved, and sends nothing, when no Customer pays.
func (t *TokenUsage) Track(ctx context.Context, ev Event) error {
	if ev.CustomerID != "" {
		return fmt.Errorf("%w: FromToken fills CustomerID; pass the Customer as TokenOptions.CustomerID", ErrInvalidRequest)
	}
	if ev.Attribution != (Attribution{}) {
		return fmt.Errorf("%w: FromToken fills the attribution from the token; use Usage.Track to assert your own", ErrInvalidRequest)
	}
	q, err := ready(ev)
	if err != nil {
		return err
	}
	customerID, err := t.token.customer(ctx, t.c)
	if err != nil {
		return err
	}
	q.event.CustomerID = customerID
	q.event.Attribution = t.token.attribution
	return t.c.batcher.add(q)
}

// check refuses an event the ingest host would reject for its envelope,
// before it waits in a batch.
func (ev Event) check() error {
	if err := checkTransactionID(ev.TransactionID); err != nil {
		return err
	}
	if ev.EventType == "" {
		return fmt.Errorf("%w: EventType is required", ErrInvalidRequest)
	}
	return nil
}

// checkTransactionID refuses a transaction id the API would: empty, longer
// than 128 characters, or not printable ASCII.
func checkTransactionID(id string) error {
	if n := len(id); n == 0 || n > maxTransactionID {
		return fmt.Errorf("%w: TransactionID is required, 1 to %d characters", ErrInvalidRequest, maxTransactionID)
	}
	for i := 0; i < len(id); i++ {
		if b := id[i]; b < 0x20 || b > 0x7e {
			return fmt.Errorf("%w: TransactionID is printable ASCII only", ErrInvalidRequest)
		}
	}
	return nil
}

// encodeProperties encodes properties when they are tracked, so a value that
// cannot be sent fails its own Track, never its batch, and a map changed
// afterwards changes nothing.
func encodeProperties(properties map[string]any) (json.RawMessage, error) {
	if len(properties) == 0 {
		return nil, nil
	}
	raw, err := json.Marshal(properties)
	if err != nil {
		return nil, fmt.Errorf("%w: Properties: %w", ErrInvalidRequest, err)
	}
	return raw, nil
}

// ready checks an event, before its Customer is looked up, and readies it to
// wait for its batch: its properties encoded, its time stamped.
func ready(ev Event) (queued, error) {
	if err := ev.check(); err != nil {
		return queued{}, err
	}
	properties, err := encodeProperties(ev.Properties)
	if err != nil {
		return queued{}, err
	}
	now := time.Now()
	if ev.Timestamp.IsZero() {
		ev.Timestamp = now
	}
	return queued{event: ev, properties: properties, at: now}, nil
}

// batcher sends tracked events in batches of up to size, each waiting at
// most interval, from one goroutine.
type batcher struct {
	c        *Client
	size     int
	interval time.Duration

	// in holds the events waiting for the sender. mu guards closing it:
	// add holds it for reading while it sends to in.
	in      chan queued
	flushes chan chan struct{}
	mu      sync.RWMutex
	closed  bool

	// ctx is every send's context; cancel abandons them at Close's deadline.
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
}

func newBatcher(c *Client, size int, interval time.Duration, pending int) *batcher {
	b := &batcher{
		c:        c,
		size:     size,
		interval: interval,
		in:       make(chan queued, pending),
		flushes:  make(chan chan struct{}),
		done:     make(chan struct{}),
	}
	b.ctx, b.cancel = context.WithCancel(context.Background())
	go b.run()
	return b
}

func (b *batcher) add(q queued) error {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.closed {
		return ErrClosed
	}
	select {
	case b.in <- q:
		return nil
	default:
		return fmt.Errorf("%w: %d are waiting", ErrQueueFull, cap(b.in))
	}
}

// run is the sender: it gathers events into a batch, and sends it when it
// is full, when its first event has waited the interval, on a flush, and
// once the queue is closed.
func (b *batcher) run() {
	defer close(b.done)
	defer b.cancel()

	var (
		batch []queued
		timer *time.Timer
		due   <-chan time.Time
	)
	send := func() {
		if timer != nil {
			timer.Stop()
			timer, due = nil, nil
		}
		if len(batch) > 0 {
			b.c.send(b.ctx, batch)
			batch = nil
		}
	}
	gather := func(q queued) {
		batch = append(batch, q)
		switch {
		case len(batch) >= b.size:
			send()
		case timer == nil:
			// The first event of a batch may have waited behind a slow send.
			timer = time.NewTimer(max(b.interval-time.Since(q.at), 0))
			due = timer.C
		}
	}

	for {
		select {
		case q, ok := <-b.in:
			if !ok {
				send()
				return
			}
			gather(q)
		case <-due:
			timer, due = nil, nil
			send()
		case ack := <-b.flushes:
			for n := len(b.in); n > 0; n-- {
				q, ok := <-b.in
				if !ok {
					break
				}
				gather(q)
			}
			send()
			close(ack)
		}
	}
}

func (b *batcher) flush(ctx context.Context) error {
	ack := make(chan struct{})
	select {
	case b.flushes <- ack:
	case <-b.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-ack:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (b *batcher) close(ctx context.Context) error {
	b.mu.Lock()
	if !b.closed {
		b.closed = true
		close(b.in)
	}
	b.mu.Unlock()

	select {
	case <-b.done:
		return nil
	case <-ctx.Done():
		// What is still in flight or queued fails at once, and is reported.
		b.cancel()
		<-b.done
		return fmt.Errorf("billing: closed before every event was delivered: %w", ctx.Err())
	}
}

// send delivers one batch, retrying it whole with the same transaction ids
// and idempotency key, and reports what was not delivered.
func (c *Client) send(ctx context.Context, batch []queued) {
	body := make([]management.SentUsageEventInput, len(batch))
	for i, q := range batch {
		body[i] = q.input()
	}
	key := newIdempotencyKey()
	var res *management.IngestResult
	err := c.retry(ctx, func() error {
		var err error
		res, err = c.api.Billing.Usage.CreateEvents(ctx, body, management.WithMaxRetries(0), management.WithIdempotencyKey(key))
		return err
	})
	if err != nil {
		events := make([]Event, len(batch))
		for i, q := range batch {
			events[i] = q.event
		}
		c.report(&DeliveryError{Events: events, Err: err})
		return
	}
	for _, r := range res.Results {
		i := int(r.Index)
		if i < 0 || i >= len(batch) {
			continue
		}
		switch {
		case r.Status == "rejected":
			c.report(&RejectedError{Event: batch[i].event, Code: deref(r.Code), Message: deref(r.Message), Violations: r.Violations})
		case len(r.Warnings) > 0:
			c.logger.Warn(warnPrefix+"an accepted usage event has warnings",
				"transaction_id", batch[i].event.TransactionID, "event_type", batch[i].event.EventType, "warnings", r.Warnings)
		}
	}
}
