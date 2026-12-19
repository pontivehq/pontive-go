// Package holds is the hold-and-settle core the transactions package and the
// billing package share (pontive-spec 57 §7.3, 56 §6.1): the queue that
// sends settles and releases off the response path, the memory of each
// feature's on_unavailable, who pays, and the late write of a call let
// through while billing did not answer.
package holds

import (
	"context"
	"errors"
	"fmt"
	"math"
	mrand "math/rand/v2"
	"net/http"
	"sync"
	"time"

	"github.com/pontivehq/pontive-go/management"
)

// MaxRetryWait caps one wait between a background call's retries.
const MaxRetryWait = time.Minute

// Queue runs the calls sent off the response path, each retried until it
// succeeds, fails in a way a repeat would not fix, its deadline passes, or
// Close's context ends. The retry is kept in memory: a process that stops
// first leaves a hold to expire at its held amounts, the backstop
// (pontive-spec 57 §7.3).
type Queue struct {
	report func(error)
	closed error
	ctx    context.Context
	cancel context.CancelFunc

	mu       sync.Mutex
	isClosed bool
	pending  int
	idle     chan struct{} // closed when pending falls to zero
}

// NewQueue returns a queue that hands what fails to report, and answers
// closed to a call made after Close.
func NewQueue(report func(error), closed error) *Queue {
	q := &Queue{report: report, closed: closed, idle: make(chan struct{})}
	close(q.idle)
	q.ctx, q.cancel = context.WithCancel(context.Background())
	return q
}

// Run starts call in the background, retried until until; failed wraps the
// last error before it is reported. The channel it returns is closed once
// the call succeeded or was given up.
func (q *Queue) Run(until time.Time, call func(context.Context) error, failed func(error) error) (<-chan struct{}, error) {
	q.mu.Lock()
	if q.isClosed {
		q.mu.Unlock()
		return nil, q.closed
	}
	if q.pending == 0 {
		q.idle = make(chan struct{})
	}
	q.pending++
	q.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer q.done()
		defer close(done)
		if err := q.retry(until, call); err != nil {
			q.report(failed(err))
		}
	}()
	return done, nil
}

func (q *Queue) done() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.pending--; q.pending == 0 {
		close(q.idle)
	}
}

// retry calls call until it succeeds or fails in a way a repeat would not
// fix (a 4xx other than 408 and 429), waiting after each failure for its
// Retry-After or a backoff, until until passes or Close's context ends.
func (q *Queue) retry(until time.Time, call func(context.Context) error) error {
	for attempt := 0; ; attempt++ {
		err := call(q.ctx)
		if err == nil || !Retryable(err) || q.ctx.Err() != nil {
			return err
		}
		wait := Backoff(attempt)
		var apiErr *management.APIError
		if errors.As(err, &apiErr) {
			if d, ok := apiErr.RetryAfter(); ok {
				wait = min(d, MaxRetryWait)
			}
		}
		if time.Now().Add(wait).After(until) {
			return err
		}
		if sleepErr := Sleep(q.ctx, wait); sleepErr != nil {
			return fmt.Errorf("%w; retrying it was abandoned: %w", err, sleepErr)
		}
	}
}

// Wait waits until nothing is pending, or ctx ends.
func (q *Queue) Wait(ctx context.Context) error {
	q.mu.Lock()
	idle := q.idle
	q.mu.Unlock()
	select {
	case <-idle:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close stops taking calls and waits for the pending ones. When ctx ends
// first, they are abandoned and report their failure, and Close returns
// ctx's error.
func (q *Queue) Close(ctx context.Context) error {
	q.mu.Lock()
	q.isClosed = true
	q.mu.Unlock()
	if err := q.Wait(ctx); err != nil {
		q.cancel()
		_ = q.Wait(context.Background())
		return err
	}
	q.cancel()
	return nil
}

// Retryable reports whether a repeat could succeed: a 408, a 429, a 5xx or
// a network failure.
func Retryable(err error) bool {
	var apiErr *management.APIError
	if errors.As(err, &apiErr) {
		s := apiErr.StatusCode
		return s == http.StatusRequestTimeout || s == http.StatusTooManyRequests || s >= http.StatusInternalServerError
	}
	var connErr *management.ConnectionError
	return errors.As(err, &connErr)
}

// Backoff waits 0.5s doubling per attempt, at most 8s, with jitter.
func Backoff(attempt int) time.Duration {
	d := math.Min(0.5*math.Pow(2, float64(attempt)), 8)
	jitter := 0.75 + mrand.Float64()*0.5 //nolint:gosec // jitter, not a secret
	return time.Duration(d * jitter * float64(time.Second))
}

// Sleep waits d, or until ctx ends.
func Sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
