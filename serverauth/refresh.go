package serverauth

import (
	"context"
	"sync"
	"time"

	"github.com/pontivehq/pontive-go/internal/flight"
	"github.com/pontivehq/pontive-go/internal/oidc"
)

// recentResult is how long a refresh's result is handed to late arrivals. It
// matches the issuer's reuse grace window.
const recentResult = 30 * time.Second

// coordinator runs one refresh per session, however many requests ask for it.
//
// With rotation on, every refresh spends the token it presents. A page that
// fires several requests the moment its access token expires would otherwise
// refresh once per request, and every request after the first would present a
// token the first had already spent, which the issuer reads as theft.
//
// Two layers, in this process:
//
//   - In flight: requests for the same refresh token share one call.
//   - Recently done: a request that arrives a moment later still holding the
//     old cookie (its browser had not yet stored the new one) is handed the
//     same result rather than spending the old token again.
//
// Across processes, several replicas of the app, the issuer's reuse grace
// window covers the same race, so no shared lock is needed. Keys are the
// token's SHA-256, so neither map holds a live credential.
type coordinator struct {
	now     func() time.Time
	flights flight.Group[string, *storedSession]

	mu     sync.Mutex
	recent map[string]recent
}

type recent struct {
	at     time.Time
	result *storedSession
}

func newCoordinator(now func() time.Time) *coordinator {
	return &coordinator{now: now, recent: map[string]recent{}}
}

func (c *coordinator) run(ctx context.Context, refreshToken string, refresh func(context.Context) (*storedSession, error)) (*storedSession, error) {
	key := oidc.SHA256Hex(refreshToken)

	c.mu.Lock()
	cutoff := c.now().Add(-recentResult)
	for k, r := range c.recent {
		if r.at.Before(cutoff) {
			delete(c.recent, k)
		}
	}
	done, ok := c.recent[key]
	c.mu.Unlock()
	if ok {
		return done.result, nil
	}

	return c.flights.Do(ctx, key, func(ctx context.Context) (*storedSession, error) {
		result, err := refresh(ctx)
		if err != nil {
			// A passing failure is not handed to anyone else.
			return nil, err
		}
		c.mu.Lock()
		c.recent[key] = recent{at: c.now(), result: result}
		c.mu.Unlock()
		return result, nil
	})
}
