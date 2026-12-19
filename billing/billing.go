package billing

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math"
	mrand "math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/pontivehq/pontive-go/internal/holds"
	"github.com/pontivehq/pontive-go/management"
)

// The defaults of a zero Config.
const (
	// DefaultBatchSize is the most events in one ingest request, the API's own
	// limit.
	DefaultBatchSize = 500
	// DefaultFlushInterval is the longest a tracked event waits for its batch
	// to fill before the batch is sent.
	DefaultFlushInterval = time.Second
	// DefaultMaxPending is how many tracked events may wait to be sent.
	DefaultMaxPending = 10_000
	// DefaultMaxRetries is how many times a batch, a check, a consume or a
	// Customer lookup is retried after a 429, a 5xx or a network failure.
	DefaultMaxRetries = 3
	// DefaultCustomerTTL is how long an organization's Customer is cached.
	DefaultCustomerTTL = 5 * time.Minute
)

const (
	maxRetryWait       = 60 * time.Second
	maxCachedCustomers = 10_000
	warnPrefix         = "[pontive] "
)

var (
	// ErrInvalidConfig is wrapped by every configuration error New returns.
	ErrInvalidConfig = errors.New("billing: invalid configuration")
	// ErrCustomerUnresolved is FromToken finding no Customer to bill
	// (customer_unresolved, pontive-spec 33, SDK): the token names no
	// organization and no CustomerID was passed, or the organization has no
	// Customer. Nothing was sent. Create the Customer, or pass CustomerID.
	ErrCustomerUnresolved = errors.New("billing: customer_unresolved")
	// ErrInvalidRequest is wrapped by the refusal of an event, a check or a
	// consume that lacks what the API requires; nothing was sent.
	ErrInvalidRequest = errors.New("billing: invalid request")
	// ErrQueueFull is Track refusing an event while Config.MaxPending events
	// already wait to be sent.
	ErrQueueFull = errors.New("billing: too many events waiting to be sent")
	// ErrClosed is Track, or a hold's settle or release, called after Close.
	ErrClosed = errors.New("billing: the client is closed")
)

// Config configures a [Client]. Every field is optional.
type Config struct {
	// Management sends the usage, the checks and the consumes, and looks up
	// who pays. Its credential is a secret key with the decision role
	// (sys:meter:ingest, sys:billing:check, sys:authz:check and
	// instance:read), the key the transactions package calls with too; one with
	// usage_ingest can only Usage.Track with an explicit CustomerID. Default:
	// management.New(management.Config{}), PONTIVE_SECRET_KEY.
	Management *management.Client
	// BatchSize is the most events in one ingest request, 1 to 500.
	// DefaultBatchSize when zero.
	BatchSize int
	// FlushInterval is the longest a tracked event waits for its batch to
	// fill. DefaultFlushInterval when zero.
	FlushInterval time.Duration
	// MaxPending is how many tracked events may wait to be sent; Track refuses
	// more with ErrQueueFull. DefaultMaxPending when zero.
	MaxPending int
	// MaxRetries is how many times a batch, a check, a consume or a lookup is
	// retried after a 429, a 5xx or a network failure, each with the same
	// transaction ids. DefaultMaxRetries when zero; a negative value turns
	// retries off.
	MaxRetries int
	// CustomerTTL is how long an organization's Customer is cached.
	// DefaultCustomerTTL when zero.
	CustomerTTL time.Duration
	// OnError receives what a send could not deliver: a *RejectedError for
	// each event the ingest host rejected, such as customer_not_found, a
	// *DeliveryError for a batch that failed after its retries or was still
	// pending when Close's context ended, and a *HoldError for a hold's
	// settle or release sent in the background that failed. It is called
	// from the goroutine that sends, so it must not block for long.
	// Default: logged.
	OnError func(error)
	// Logger receives delivery failures, when OnError is nil, and the
	// warnings ingest answers for accepted events. slog.Default() when nil.
	Logger *slog.Logger
}

// Client sends usage and decides entitlements for verified principals. Safe
// for concurrent use; create one per process and Close it on shutdown.
type Client struct {
	// Usage sends usage events.
	Usage *Usage
	// Entitlements checks and consumes entitlements.
	Entitlements *Entitlements

	api        *management.Client
	maxRetries int
	onError    func(error)
	logger     *slog.Logger
	customers  *customers
	batcher    *batcher
	memory     *holds.Memory
	queue      *holds.Queue
}

// New returns a client and starts its sender. Close it on shutdown, to send
// what is pending.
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
	size := cfg.BatchSize
	switch {
	case size == 0:
		size = DefaultBatchSize
	case size < 0 || size > DefaultBatchSize:
		return nil, fmt.Errorf("%w: BatchSize is %d; it is 1 to %d", ErrInvalidConfig, size, DefaultBatchSize)
	}
	interval := cfg.FlushInterval
	switch {
	case interval == 0:
		interval = DefaultFlushInterval
	case interval < 0:
		return nil, fmt.Errorf("%w: FlushInterval is negative", ErrInvalidConfig)
	}
	pending := cfg.MaxPending
	switch {
	case pending == 0:
		pending = DefaultMaxPending
	case pending < 0:
		return nil, fmt.Errorf("%w: MaxPending is negative", ErrInvalidConfig)
	}
	retries := cfg.MaxRetries
	switch {
	case retries == 0:
		retries = DefaultMaxRetries
	case retries < 0:
		retries = 0
	}
	ttl := cfg.CustomerTTL
	switch {
	case ttl == 0:
		ttl = DefaultCustomerTTL
	case ttl < 0:
		return nil, fmt.Errorf("%w: CustomerTTL is negative", ErrInvalidConfig)
	}

	c := &Client{api: api, maxRetries: retries, onError: cfg.OnError, logger: logger}
	c.Usage = &Usage{c: c}
	c.Entitlements = &Entitlements{c: c}
	c.customers = newCustomers(c, ttl)
	c.batcher = newBatcher(c, size, interval, pending)
	c.memory = holds.NewMemory()
	c.queue = holds.NewQueue(c.report, ErrClosed)
	return c, nil
}

// Flush sends every event tracked before it, and every hold's settle and
// release, and waits until each is delivered or reported to OnError, or ctx
// ends.
func (c *Client) Flush(ctx context.Context) error {
	if err := c.batcher.flush(ctx); err != nil {
		return err
	}
	return c.queue.Wait(ctx)
}

// Close stops taking events, settles and releases, sends what is pending
// and waits for it. When ctx ends first, what is still unsent is abandoned
// and reported to OnError, a *DeliveryError or a *HoldError, and Close
// returns ctx's error. Checks, consumes and holds still work after Close;
// Track, a settle and a release answer ErrClosed.
func (c *Client) Close(ctx context.Context) error {
	err := c.batcher.close(ctx)
	if qerr := c.queue.Close(ctx); qerr != nil && err == nil {
		err = fmt.Errorf("billing: closed before every settle and release was sent: %w", qerr)
	}
	return err
}

// report hands an undelivered send to OnError, or logs it.
func (c *Client) report(err error) {
	if c.onError != nil {
		c.onError(err)
		return
	}
	c.logger.Error(warnPrefix+"usage was not delivered", "error", err)
}

// RejectedError is an event the ingest host rejected (pontive-spec 33, Error
// Handling): customer_not_found, duplicate_mismatch, timestamp_too_old,
// schema_mismatch and the like. Resending it unchanged is rejected again.
type RejectedError struct {
	// Event is the event as it was sent, its Customer and attribution filled.
	Event Event
	// Code is the per-event code.
	Code string
	// Message describes it.
	Message string
	// Violations list why a schema_mismatch event does not fit its event
	// type.
	Violations []management.SchemaIssue
}

func (e *RejectedError) Error() string {
	return fmt.Sprintf("billing: the usage event %q was rejected: %s: %s", e.Event.TransactionID, e.Code, e.Message)
}

// DeliveryError is a batch of events that was not delivered: the ingest host
// refused the request, it kept failing past the retries, or Close's context
// ended first. Tracking the events again resends them with their transaction
// ids, which the ingest host deduplicates.
type DeliveryError struct {
	// Events are the batch's events, as they were sent.
	Events []Event
	// Err is the last failure: a *management.APIError, a
	// *management.ConnectionError or the context's error.
	Err error
}

func (e *DeliveryError) Error() string {
	return fmt.Sprintf("billing: %d usage events were not delivered: %v", len(e.Events), e.Err)
}

func (e *DeliveryError) Unwrap() error { return e.Err }

// retry calls call until it succeeds, fails in a way a repeat would not fix,
// or MaxRetries is spent. Every call here is safe to repeat: ingest and
// consume are idempotent on their transaction ids, and a check or a lookup
// changes nothing. A 429 (consume_busy included) and a 5xx wait for
// Retry-After when the answer has one.
func (c *Client) retry(ctx context.Context, call func() error) error {
	for attempt := 0; ; attempt++ {
		err := call()
		if err == nil || ctx.Err() != nil || attempt >= c.maxRetries {
			return err
		}
		wait, ok := retryWait(err, attempt)
		if !ok {
			return err
		}
		if waitErr := sleep(ctx, wait); waitErr != nil {
			return fmt.Errorf("%w; retrying it was abandoned: %w", err, waitErr)
		}
	}
}

// retryWait is how long to wait before repeating a call that failed with
// err, and whether to repeat it at all.
func retryWait(err error, attempt int) (time.Duration, bool) {
	var apiErr *management.APIError
	if errors.As(err, &apiErr) {
		s := apiErr.StatusCode
		if s == http.StatusTooManyRequests || s == http.StatusRequestTimeout || s >= http.StatusInternalServerError {
			return backoff(attempt, apiErr.Header), true
		}
		return 0, false
	}
	var connErr *management.ConnectionError
	if errors.As(err, &connErr) {
		return backoff(attempt, nil), true
	}
	return 0, false
}

// backoff honours Retry-After (seconds or an HTTP date, at most a minute),
// else waits 0.5s doubling per attempt, at most 8s, with jitter.
func backoff(attempt int, h http.Header) time.Duration {
	if h != nil {
		if ra := strings.TrimSpace(h.Get("Retry-After")); ra != "" {
			if secs, err := strconv.ParseFloat(ra, 64); err == nil && secs >= 0 {
				return min(time.Duration(secs*float64(time.Second)), maxRetryWait)
			}
			if t, err := http.ParseTime(ra); err == nil {
				return min(max(time.Until(t), 0), maxRetryWait)
			}
		}
	}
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

// newIdempotencyKey is one batch's X-Idempotency-Key, the same on each of its
// retries.
func newIdempotencyKey() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
