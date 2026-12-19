// Package testissuer is a local mock Pontive issuer for tests: discovery,
// JWKS, token, pushed authorization request, revocation, userinfo and
// end-session endpoints and the frontend API on an httptest server, with keys
// that can be rotated and tokens signed on demand.
package testissuer

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// Key is a signing key the issuer publishes (or not).
type Key struct {
	ID      string
	Alg     string
	Private crypto.Signer
}

// Issuer is a running mock issuer.
type Issuer struct {
	t      testing.TB
	Server *httptest.Server
	URL    string

	mu        sync.Mutex
	published []Key
	signing   Key

	// TokenHandler answers POST /token; set it per test.
	TokenHandler http.HandlerFunc
	// PARHandler answers POST /oauth2/par; nil answers 201 with a new
	// request_uri, urn:ietf:params:oauth:request_uri:r1, r2, ….
	PARHandler http.HandlerFunc
	// RevokeHandler answers POST /oauth2/revoke; nil answers 200.
	RevokeHandler http.HandlerFunc
	// FrontendHandler answers everything under /v1/frontend/; nil answers 404.
	FrontendHandler http.HandlerFunc
	// UserInfo is what /userinfo answers.
	UserInfo map[string]any

	DiscoveryFetches atomic.Int32
	JWKSFetches      atomic.Int32
	TokenCalls       atomic.Int32
	UserInfoCalls    atomic.Int32
	PARCalls         atomic.Int32
	RevokeCalls      atomic.Int32
	// FailJWKS makes the JWKS endpoint answer 500.
	FailJWKS atomic.Bool
	// NoPAR leaves the pushed authorization request and revocation endpoints
	// out of discovery.
	NoPAR atomic.Bool
}

// New starts an issuer with one RSA key, and stops it when the test ends.
func New(t testing.TB) *Issuer {
	t.Helper()
	is := &Issuer{t: t}
	is.signing = is.NewRSAKey("k1")
	is.published = []Key{is.signing}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		is.DiscoveryFetches.Add(1)
		d := map[string]any{
			"issuer":                 is.URL,
			"authorization_endpoint": is.URL + "/oauth2/authorize",
			"token_endpoint":         is.URL + "/oauth2/token",
			"jwks_uri":               is.URL + "/oauth2/jwks.json",
			"userinfo_endpoint":      is.URL + "/oauth2/userinfo",
			"end_session_endpoint":   is.URL + "/oauth2/logout",
		}
		if !is.NoPAR.Load() {
			d["pushed_authorization_request_endpoint"] = is.URL + "/oauth2/par"
			d["revocation_endpoint"] = is.URL + "/oauth2/revoke"
		}
		writeJSON(w, d)
	})
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"issuer": is.URL, "token_endpoint": is.URL + "/oauth2/token"})
	})
	mux.HandleFunc("GET /oauth2/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		is.JWKSFetches.Add(1)
		if is.FailJWKS.Load() {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		is.mu.Lock()
		keys := make([]jose.JSONWebKey, 0, len(is.published))
		for _, k := range is.published {
			keys = append(keys, jose.JSONWebKey{Key: k.Private.Public(), KeyID: k.ID, Algorithm: k.Alg, Use: "sig"})
		}
		is.mu.Unlock()
		writeJSON(w, jose.JSONWebKeySet{Keys: keys})
	})
	mux.HandleFunc("POST /oauth2/token", func(w http.ResponseWriter, r *http.Request) {
		is.TokenCalls.Add(1)
		if is.TokenHandler == nil {
			http.Error(w, `{"error":"server_error"}`, http.StatusInternalServerError)
			return
		}
		is.TokenHandler(w, r)
	})
	mux.HandleFunc("POST /oauth2/par", func(w http.ResponseWriter, r *http.Request) {
		n := is.PARCalls.Add(1)
		if is.PARHandler != nil {
			is.PARHandler(w, r)
			return
		}
		TokenJSON(w, http.StatusCreated, map[string]any{
			"request_uri": "urn:ietf:params:oauth:request_uri:r" + strconv.Itoa(int(n)),
			"expires_in":  90,
		})
	})
	mux.HandleFunc("POST /oauth2/revoke", func(w http.ResponseWriter, r *http.Request) {
		is.RevokeCalls.Add(1)
		if is.RevokeHandler != nil {
			is.RevokeHandler(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/v1/frontend/", func(w http.ResponseWriter, r *http.Request) {
		if is.FrontendHandler == nil {
			http.NotFound(w, r)
			return
		}
		is.FrontendHandler(w, r)
	})
	mux.HandleFunc("GET /oauth2/userinfo", func(w http.ResponseWriter, r *http.Request) {
		is.UserInfoCalls.Add(1)
		writeJSON(w, is.UserInfo)
	})
	is.Server = httptest.NewServer(mux)
	is.URL = is.Server.URL
	t.Cleanup(is.Server.Close)
	return is
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// NewRSAKey makes an RS256 key (not yet published).
func (is *Issuer) NewRSAKey(id string) Key {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		is.t.Fatal(err)
	}
	return Key{ID: id, Alg: "RS256", Private: k}
}

// NewECKey makes an ES256 key (not yet published).
func (is *Issuer) NewECKey(id string) Key {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		is.t.Fatal(err)
	}
	return Key{ID: id, Alg: "ES256", Private: k}
}

// Rotate publishes a new key beside the old ones and signs with it from now on.
func (is *Issuer) Rotate(k Key) {
	is.mu.Lock()
	defer is.mu.Unlock()
	is.published = append(is.published, k)
	is.signing = k
}

// Publish replaces the published keys.
func (is *Issuer) Publish(keys ...Key) {
	is.mu.Lock()
	defer is.mu.Unlock()
	is.published = keys
}

// SigningKey is the key tokens are signed with.
func (is *Issuer) SigningKey() Key {
	is.mu.Lock()
	defer is.mu.Unlock()
	return is.signing
}

// Claims are a token's claims.
type Claims = map[string]any

// AccessToken signs an RFC 9068 access token (typ at+jwt) for audience, with
// sensible claims that extra overrides (a nil value deletes a claim).
func (is *Issuer) AccessToken(audience string, extra Claims) string {
	now := time.Now()
	claims := Claims{
		"iss":       is.URL,
		"sub":       "user_alice",
		"aud":       audience,
		"client_id": "app_123",
		"exp":       now.Add(15 * time.Minute).Unix(),
		"iat":       now.Unix(),
		"scope":     "openid files:read",
	}
	for k, v := range extra {
		if v == nil {
			delete(claims, k)
		} else {
			claims[k] = v
		}
	}
	return is.Sign(is.SigningKey(), map[string]any{"typ": "at+jwt"}, claims)
}

// IDToken signs an ID token for clientID with nonce.
func (is *Issuer) IDToken(clientID, nonce string, extra Claims) string {
	now := time.Now()
	claims := Claims{
		"iss":   is.URL,
		"sub":   "user_alice",
		"aud":   clientID,
		"exp":   now.Add(5 * time.Minute).Unix(),
		"iat":   now.Unix(),
		"nonce": nonce,
		"email": "alice@example.com",
		"name":  "Alice",
		"sid":   "sess_1",
	}
	for k, v := range extra {
		if v == nil {
			delete(claims, k)
		} else {
			claims[k] = v
		}
	}
	return is.Sign(is.SigningKey(), map[string]any{"typ": "JWT"}, claims)
}

// Sign signs claims with key; header adds to {alg, kid}.
func (is *Issuer) Sign(k Key, header map[string]any, claims Claims) string {
	opts := (&jose.SignerOptions{}).WithHeader("kid", k.ID)
	for name, v := range header {
		opts = opts.WithHeader(jose.HeaderKey(name), v)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.SignatureAlgorithm(k.Alg), Key: k.Private}, opts)
	if err != nil {
		is.t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		is.t.Fatal(err)
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		is.t.Fatal(err)
	}
	s, err := obj.CompactSerialize()
	if err != nil {
		is.t.Fatal(err)
	}
	return s
}

func segment(v any) string {
	b, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Unsigned is an alg none token.
func Unsigned(claims Claims) string {
	return segment(map[string]any{"alg": "none", "typ": "at+jwt"}) + "." + segment(claims) + "."
}

// HMACWithPublicKey is the RS256→HS256 confusion attack: an HS256 token whose
// secret is the issuer's public key as published.
func (is *Issuer) HMACWithPublicKey(claims Claims) string {
	k := is.SigningKey()
	pub, err := json.Marshal(jose.JSONWebKey{Key: k.Private.Public(), KeyID: k.ID})
	if err != nil {
		is.t.Fatal(err)
	}
	signingInput := segment(map[string]any{"alg": "HS256", "typ": "at+jwt", "kid": k.ID}) + "." + segment(claims)
	mac := hmac.New(sha256.New, pub)
	mac.Write([]byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// TokenJSON answers a token request.
func TokenJSON(w http.ResponseWriter, status int, body map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// Errorf reports a failure from a handler, which runs off the test goroutine.
func (is *Issuer) Errorf(format string, args ...any) {
	is.t.Errorf(format, args...)
}

// LogBuffer is a goroutine-safe buffer for a test logger.
type LogBuffer struct {
	mu  sync.Mutex
	buf []byte
}

func (b *LogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *LogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}
