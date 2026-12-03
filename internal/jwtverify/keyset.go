package jwtverify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/pontivehq/pontive-go/internal/flight"
)

const (
	// KeysTTL is how long a fetched key set is used before it is fetched again.
	KeysTTL = 10 * time.Minute
	// RefetchCooldown is the least time between two fetches forced by a key id
	// the set does not hold, so a stream of junk kids cannot hammer the issuer.
	RefetchCooldown = 30 * time.Second
	// maxJWKSBytes bounds a key set response.
	maxJWKSBytes = 1 << 20
)

// ErrKeysUnavailable means the issuer's keys could not be fetched: the token
// may be fine, the verifier cannot tell.
var ErrKeysUnavailable = errors.New("pontive: the issuer's signing keys could not be fetched")

// KeySet is one issuer's JSON Web Key Set, fetched on first use, cached for
// KeysTTL and refetched early (at most every RefetchCooldown) when a token
// names a key id the set does not hold, which is how a key rotation at the
// issuer is picked up without waiting out the cache.
type KeySet struct {
	uri    func(context.Context) (string, error)
	client *http.Client
	logger *slog.Logger
	now    func() time.Time

	mu        sync.Mutex
	keys      []jose.JSONWebKey
	fetchedAt time.Time
	forcedAt  time.Time

	fetches flight.Group[struct{}, []jose.JSONWebKey]
}

// NewKeySet returns a key set fetched from the URI uri resolves (the issuer's
// discovered jwks_uri).
func NewKeySet(uri func(context.Context) (string, error), client *http.Client, logger *slog.Logger, now func() time.Time) *KeySet {
	if now == nil {
		now = time.Now
	}
	return &KeySet{uri: uri, client: client, logger: logger, now: now}
}

// Keys returns the cached keys, fetching them when there are none or they are
// older than KeysTTL. A refetch that fails while keys are cached keeps them,
// logged, so an issuer outage does not refuse every token.
func (k *KeySet) Keys(ctx context.Context) ([]jose.JSONWebKey, error) {
	k.mu.Lock()
	keys, fresh := k.keys, k.keys != nil && k.now().Sub(k.fetchedAt) < KeysTTL
	k.mu.Unlock()
	if fresh {
		return keys, nil
	}

	got, err := k.fetch(ctx, false)
	if err != nil {
		if keys != nil {
			k.logger.Warn("[pontive] refreshing the issuer's keys failed; using the cached set", "error", err)
			return keys, nil
		}
		return nil, err
	}
	return got, nil
}

// Refetch fetches the keys again because a token named a key id the cached set
// does not hold, and returns the newest keys. Within RefetchCooldown of the
// last forced fetch it fetches nothing: it waits for a fetch in flight, if
// any, and returns the cached keys, which that fetch may have just updated.
func (k *KeySet) Refetch(ctx context.Context) ([]jose.JSONWebKey, error) {
	k.mu.Lock()
	if !k.forcedAt.IsZero() && k.now().Sub(k.forcedAt) < RefetchCooldown {
		k.mu.Unlock()
		k.fetches.Wait(ctx, struct{}{})
		k.mu.Lock()
		defer k.mu.Unlock()
		return k.keys, nil
	}
	k.forcedAt = k.now()
	k.mu.Unlock()
	return k.fetch(ctx, true)
}

// fetch fetches the keys, one fetch at a time. Unless forced, a fetch that
// finds fresh keys (another request's fetch finished meanwhile) uses them.
func (k *KeySet) fetch(ctx context.Context, force bool) ([]jose.JSONWebKey, error) {
	return k.fetches.Do(ctx, struct{}{}, func(ctx context.Context) ([]jose.JSONWebKey, error) {
		if !force {
			k.mu.Lock()
			keys, fresh := k.keys, k.keys != nil && k.now().Sub(k.fetchedAt) < KeysTTL
			k.mu.Unlock()
			if fresh {
				return keys, nil
			}
		}
		uri, err := k.uri(ctx)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrKeysUnavailable, err)
		}
		keys, err := fetchKeys(ctx, k.client, uri)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrKeysUnavailable, err)
		}
		k.mu.Lock()
		k.keys, k.fetchedAt = keys, k.now()
		k.mu.Unlock()
		return keys, nil
	})
}

// fetchKeys reads a JWK set, keeping each key it can parse. A key of a type
// go-jose does not know (an encryption key on another curve, say) is skipped
// rather than failing the whole set.
func fetchKeys(ctx context.Context, client *http.Client, uri string) ([]jose.JSONWebKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS fetch failed for %s: %d", uri, res.StatusCode)
	}

	var doc struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, maxJWKSBytes)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("JWKS at %s is not a key set: %w", uri, err)
	}

	keys := make([]jose.JSONWebKey, 0, len(doc.Keys))
	for _, raw := range doc.Keys {
		var key jose.JSONWebKey
		if err := key.UnmarshalJSON(raw); err != nil {
			continue
		}
		if !key.IsPublic() {
			// A private or symmetric key has no business in a published set.
			continue
		}
		keys = append(keys, key)
	}
	return keys, nil
}
