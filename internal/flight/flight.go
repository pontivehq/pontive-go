// Package flight runs one call per key at a time and shares its result with
// every caller that asks for the same key meanwhile.
//
// Unlike golang.org/x/sync/singleflight, the shared call runs on a context
// detached from the caller that started it (bounded by a timeout), and each
// caller waits only as long as its own context allows. One client hanging up
// never fails the others waiting on the same fetch or refresh.
package flight

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// DefaultTimeout bounds a shared call when the Group has none.
const DefaultTimeout = 30 * time.Second

type call[V any] struct {
	done chan struct{}
	val  V
	err  error
}

// Group deduplicates calls by key. The zero value is ready to use.
type Group[K comparable, V any] struct {
	// Timeout bounds each shared call; DefaultTimeout when zero.
	Timeout time.Duration

	mu    sync.Mutex
	calls map[K]*call[V]
}

// Do runs fn once for key while a call for key is in flight, and returns its
// result to every caller. fn gets a context that carries ctx's values but not
// its cancellation.
func (g *Group[K, V]) Do(ctx context.Context, key K, fn func(context.Context) (V, error)) (V, error) {
	return g.Begin(ctx, key, fn)(ctx)
}

// Begin starts fn for key, or joins the call already in flight for key, and
// returns once the call is registered, without waiting for it: a Wait or Do
// for key that starts after Begin returns finds this call. The function it
// returns waits for the call's result as long as its own context allows. So a
// caller can register a call while holding a lock of its own, and whoever
// later sees the state that lock guards also finds the call.
func (g *Group[K, V]) Begin(ctx context.Context, key K, fn func(context.Context) (V, error)) func(context.Context) (V, error) {
	g.mu.Lock()
	if g.calls == nil {
		g.calls = make(map[K]*call[V])
	}
	c, ok := g.calls[key]
	if !ok {
		c = &call[V]{done: make(chan struct{})}
		g.calls[key] = c
		timeout := g.Timeout
		if timeout <= 0 {
			timeout = DefaultTimeout
		}
		go func() {
			runCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
			defer func() {
				if r := recover(); r != nil {
					c.err = fmt.Errorf("pontive: shared call panicked: %v", r)
				}
				cancel()
				g.mu.Lock()
				delete(g.calls, key)
				g.mu.Unlock()
				close(c.done)
			}()
			c.val, c.err = fn(runCtx)
		}()
	}
	g.mu.Unlock()

	return func(ctx context.Context) (V, error) {
		select {
		case <-c.done:
			return c.val, c.err
		case <-ctx.Done():
			var zero V
			return zero, ctx.Err()
		}
	}
}

// Wait blocks until the call in flight for key, if any, is done, or ctx ends.
func (g *Group[K, V]) Wait(ctx context.Context, key K) {
	g.mu.Lock()
	c, ok := g.calls[key]
	g.mu.Unlock()
	if !ok {
		return
	}
	select {
	case <-c.done:
	case <-ctx.Done():
	}
}
