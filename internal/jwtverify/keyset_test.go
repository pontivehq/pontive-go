package jwtverify

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// jwksServer serves the key set its current kid names. Once hold is set, a
// request that read k1 waits until hold is closed, so the test decides which
// fetch finishes first.
type jwksServer struct {
	srv      *httptest.Server
	kid      atomic.Value // string
	hold     chan struct{}
	received chan string // the kid each request read, when it read it
}

// testKey is the public key every published set carries, under the kid the
// server names; generated once, since only the kids matter here.
var testKey = sync.OnceValue(func() *rsa.PrivateKey {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return priv
})

func newJWKSServer(t *testing.T) *jwksServer {
	t.Helper()
	priv := testKey()
	s := &jwksServer{received: make(chan string, 64)}
	s.kid.Store("k1")
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kid := s.kid.Load().(string)
		s.received <- kid
		if kid == "k1" && s.hold != nil {
			<-s.hold // only a request that read the old set is held
		}
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &priv.PublicKey, KeyID: kid, Algorithm: "RS256", Use: "sig"}}})
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *jwksServer) keySet(now func() time.Time) *KeySet {
	uri := func(context.Context) (string, error) { return s.srv.URL, nil }
	return NewKeySet(uri, s.srv.Client(), slog.New(slog.NewTextHandler(io.Discard, nil)), now)
}

// request returns the kid the next JWKS request read, failing the test when
// no request is made: a fetch that joined another instead of fetching.
func (s *jwksServer) request(t *testing.T) string {
	t.Helper()
	select {
	case kid := <-s.received:
		return kid
	case <-time.After(5 * time.Second):
		t.Fatal("no JWKS request was made")
		return ""
	}
}

func kids(keys []jose.JSONWebKey) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k.KeyID)
	}
	return out
}

// A TTL refresh that read the key set before a rotation, and finishes after
// the forced fetch that found the new key, must not put the old set back.
func TestAnOlderFetchNeverReplacesNewerKeys(t *testing.T) {
	s := newJWKSServer(t)
	clock := time.Now()
	var mu sync.Mutex
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	ks := s.keySet(now)
	ctx := context.Background()

	if _, err := ks.Keys(ctx); err != nil {
		t.Fatal(err)
	}
	s.request(t)

	// The cache expires; a TTL refresh reads k1 and is held.
	mu.Lock()
	clock = clock.Add(KeysTTL + time.Second)
	mu.Unlock()
	s.hold = make(chan struct{})
	release := sync.OnceFunc(func() { close(s.hold) })
	t.Cleanup(release) // before the server closes, which waits for held requests
	ttl := make(chan []jose.JSONWebKey, 1)
	go func() {
		keys, err := ks.Keys(ctx)
		if err != nil {
			t.Error(err)
		}
		ttl <- keys
	}()
	if kid := s.request(t); kid != "k1" {
		t.Fatalf("the TTL refresh read %s", kid)
	}

	// The issuer rotates; a token with k2 forces a fetch, which finishes first.
	s.kid.Store("k2")
	forced := make(chan []jose.JSONWebKey, 1)
	go func() {
		keys, err := ks.Refetch(ctx)
		if err != nil {
			t.Error(err)
		}
		forced <- keys
	}()
	if kid := s.request(t); kid != "k2" {
		t.Fatalf("the forced fetch read %s", kid)
	}
	if k := kids(<-forced); len(k) != 1 || k[0] != "k2" {
		t.Fatalf("the forced fetch returned %v", k)
	}

	// Now the TTL refresh, which read k1 first, finishes.
	release()
	if k := kids(<-ttl); len(k) != 1 || k[0] != "k2" {
		t.Fatalf("the TTL refresh returned %v, not the newer set", k)
	}
	keys, err := ks.Keys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if k := kids(keys); len(k) != 1 || k[0] != "k2" {
		t.Fatalf("cached %v after both fetches", k)
	}
}

// A burst of tokens signed with a new key: every request gets the new key,
// and one fetch is made for all of them.
func TestARefetchBurstSharesOneFetch(t *testing.T) {
	for range 20 {
		s := newJWKSServer(t)
		ks := s.keySet(nil)
		ctx := context.Background()
		if _, err := ks.Keys(ctx); err != nil {
			t.Fatal(err)
		}
		s.request(t)
		s.kid.Store("k2")

		var wg sync.WaitGroup
		for range 20 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				keys, err := ks.Refetch(ctx)
				if err != nil {
					t.Error(err)
					return
				}
				if k := kids(keys); len(k) != 1 || k[0] != "k2" {
					t.Errorf("a request in the burst got %v", k)
				}
			}()
		}
		wg.Wait()
		if n := len(s.received); n != 1 {
			t.Fatalf("%d fetches for the burst", n)
		}
	}
}
