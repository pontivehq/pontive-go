// Package jwtverify verifies the JWTs a Pontive issuer signs: access tokens at
// a resource server, ID tokens and access token cookies in server sessions.
package jwtverify

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// MaxTokenBytes bounds a token before anything in it is decoded.
const MaxTokenBytes = 16 << 10

// DefaultAlgorithms are the signature algorithms accepted when none are
// configured: the ones Pontive signs with or may (pontive-spec 04a). Every one
// is asymmetric.
var DefaultAlgorithms = []string{"RS256", "PS256", "ES256"}

// supported are the algorithms this package can verify at all. none and the
// HMAC family are absent on purpose: no configuration can let them in, so a
// public key can never be used as an HMAC secret.
var supported = map[string]jose.SignatureAlgorithm{
	"RS256": jose.RS256, "RS384": jose.RS384, "RS512": jose.RS512,
	"PS256": jose.PS256, "PS384": jose.PS384, "PS512": jose.PS512,
	"ES256": jose.ES256, "ES384": jose.ES384, "ES512": jose.ES512,
}

// Why a token was refused. Each is a reason the token is invalid; a caller
// wraps it in its own invalid-token error.
var (
	ErrMalformed     = errors.New("the token is not a JWT")
	ErrAlgorithm     = errors.New("the token's signing algorithm is not accepted")
	ErrTokenType     = errors.New("the token's type is not accepted")
	ErrIssuer        = errors.New("the token's issuer is not accepted")
	ErrAudience      = errors.New("the token is not for this audience")
	ErrExpired       = errors.New("the token has expired")
	ErrNotYetValid   = errors.New("the token is not valid yet")
	ErrSignature     = errors.New("the token's signature does not verify")
	ErrNoMatchingKey = errors.New("no key of the issuer matches the token")
	ErrMissingClaim  = errors.New("the token lacks a required claim")
)

// Header is the part of a JWS protected header this package reads.
type Header struct {
	Alg  string `json:"alg"`
	Typ  string `json:"typ"`
	Kid  string `json:"kid"`
	Crit []any  `json:"crit"`
}

// Expect is what a verified token must satisfy.
type Expect struct {
	// Issuer is compared with the token's iss, trailing slashes ignored.
	Issuer string
	// Audience must equal aud, or be one of its values.
	Audience string
	// AlsoAudiences are accepted in Audience's place: the API a web app signs
	// in for, whose access tokens name it rather than the app.
	AlsoAudiences []string
	// Type, when set, must equal the header's typ, compared without case and
	// with or without an application/ prefix (RFC 7515 §4.1.9).
	Type string
	// Leeway is allowed on exp and nbf.
	Leeway time.Duration
	// Algorithms is the allow-list; DefaultAlgorithms when empty.
	Algorithms []string
	// Required claims beside exp, which is always required.
	Required []string
}

// Parsed is a compact JWS split and decoded, not yet verified.
type Parsed struct {
	raw     string
	Header  Header
	Payload map[string]any
}

// Parse splits a compact JWS and decodes its header and payload without
// verifying anything. Anything that is not a three-part compact JWS of at most
// MaxTokenBytes with a JSON object payload is ErrMalformed.
func Parse(raw string) (*Parsed, error) {
	if raw == "" || len(raw) > MaxTokenBytes {
		return nil, ErrMalformed
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, ErrMalformed
	}
	var p Parsed
	p.raw = raw
	if err := decodeSegment(parts[0], &p.Header); err != nil || p.Header.Alg == "" {
		return nil, ErrMalformed
	}
	if err := decodeSegment(parts[1], &p.Payload); err != nil || p.Payload == nil {
		return nil, ErrMalformed
	}
	return &p, nil
}

func decodeSegment(segment string, out any) error {
	b, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

// Verify checks the token's signature against keys, then its claims against
// expect, and returns its claims. Keys the cached set lacks are refetched once
// (within the set's cooldown).
func Verify(ctx context.Context, p *Parsed, keys *KeySet, expect Expect, now time.Time) (map[string]any, error) {
	allowed := expect.Algorithms
	if len(allowed) == 0 {
		allowed = DefaultAlgorithms
	}
	alg, ok := supported[p.Header.Alg]
	if !ok || !slices.Contains(allowed, p.Header.Alg) {
		return nil, fmt.Errorf("%w: %q", ErrAlgorithm, p.Header.Alg)
	}
	if len(p.Header.Crit) > 0 {
		// No critical extension is understood here (RFC 7515 §4.1.11).
		return nil, fmt.Errorf("%w: unsupported crit header", ErrMalformed)
	}
	if expect.Type != "" && !sameType(p.Header.Typ, expect.Type) {
		return nil, fmt.Errorf("%w: %q", ErrTokenType, p.Header.Typ)
	}

	jws, err := jose.ParseSignedCompact(p.raw, []jose.SignatureAlgorithm{alg})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}

	set, err := keys.Keys(ctx)
	if err != nil {
		return nil, err
	}
	candidates := matching(set, p.Header)
	if len(candidates) == 0 {
		refetched, err := keys.Refetch(ctx)
		if err != nil {
			return nil, err
		}
		candidates = matching(refetched, p.Header)
	}
	if len(candidates) == 0 {
		return nil, ErrNoMatchingKey
	}

	verified := false
	for _, key := range candidates {
		if _, err := jws.Verify(key.Key); err == nil {
			verified = true
			break
		}
	}
	if !verified {
		return nil, ErrSignature
	}

	if err := checkClaims(p.Payload, expect, now); err != nil {
		return nil, err
	}
	return p.Payload, nil
}

// matching are the keys that could have signed a token with this header: the
// kid's (or every key, for a header without one), meant for signatures, whose
// own alg (if any) is the header's, of the type and size the algorithm needs.
func matching(keys []jose.JSONWebKey, h Header) []jose.JSONWebKey {
	var out []jose.JSONWebKey
	for _, key := range keys {
		if h.Kid != "" && key.KeyID != h.Kid {
			continue
		}
		if key.Use != "" && key.Use != "sig" {
			continue
		}
		if key.Algorithm != "" && key.Algorithm != h.Alg {
			continue
		}
		if !keyFits(key.Key, h.Alg) {
			continue
		}
		out = append(out, key)
	}
	return out
}

func keyFits(key any, alg string) bool {
	switch alg[:2] {
	case "RS", "PS":
		k, ok := key.(*rsa.PublicKey)
		return ok && k.N.BitLen() >= 2048
	case "ES":
		k, ok := key.(*ecdsa.PublicKey)
		if !ok {
			return false
		}
		switch alg {
		case "ES256":
			return k.Curve == elliptic.P256()
		case "ES384":
			return k.Curve == elliptic.P384()
		case "ES512":
			return k.Curve == elliptic.P521()
		}
	}
	return false
}

func sameType(got, want string) bool {
	norm := func(s string) string {
		s = strings.ToLower(s)
		return strings.TrimPrefix(s, "application/")
	}
	return norm(got) == norm(want)
}

func checkClaims(claims map[string]any, expect Expect, now time.Time) error {
	for _, name := range expect.Required {
		v, ok := claims[name]
		if !ok || v == nil || v == "" {
			return fmt.Errorf("%w: %s", ErrMissingClaim, name)
		}
	}

	iss, _ := claims["iss"].(string)
	if strings.TrimRight(iss, "/") != strings.TrimRight(expect.Issuer, "/") || iss == "" {
		return ErrIssuer
	}

	if !hasAudience(claims["aud"], expect.Audience) && !slices.ContainsFunc(expect.AlsoAudiences, func(want string) bool {
		return hasAudience(claims["aud"], want)
	}) {
		return ErrAudience
	}

	exp, ok := NumericDate(claims["exp"])
	if !ok {
		return fmt.Errorf("%w: exp", ErrMissingClaim)
	}
	if !now.Before(exp.Add(expect.Leeway)) {
		return ErrExpired
	}
	if raw, present := claims["nbf"]; present {
		nbf, ok := NumericDate(raw)
		if !ok {
			return fmt.Errorf("%w: nbf is not a number", ErrMalformed)
		}
		if now.Add(expect.Leeway).Before(nbf) {
			return ErrNotYetValid
		}
	}
	return nil
}

func hasAudience(aud any, want string) bool {
	if want == "" {
		return false
	}
	switch v := aud.(type) {
	case string:
		return v == want
	case []any:
		for _, a := range v {
			if s, ok := a.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

// NumericDate reads a JWT NumericDate (seconds since the epoch).
func NumericDate(v any) (time.Time, bool) {
	f, ok := v.(float64)
	if !ok {
		return time.Time{}, false
	}
	sec := int64(f)
	return time.Unix(sec, int64((f-float64(sec))*1e9)), true
}
