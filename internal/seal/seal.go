// Package seal is authenticated encryption of whatever the server stores in a
// cookie: a compact JWE, alg dir, enc A256GCM, under the SHA-256 of the
// configured secret, with iat and exp inside. The browser holds ciphertext it
// can neither read nor alter, which is what lets a refresh token live in a
// cookie at all.
//
// The format is @pontive/server's (jose's EncryptJWT), so a value one SDK seals
// another opens with the same secret.
package seal

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/pontivehq/pontive-go/internal/jwtverify"
)

func keyFor(secret string) []byte {
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}

// Seal encrypts payload, which must marshal to a JSON object, with iat now and
// exp now+maxAge added.
func Seal(payload any, secret string, maxAge time.Duration, now time.Time) (string, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	var claims map[string]any
	if err := json.Unmarshal(b, &claims); err != nil || claims == nil {
		return "", errors.New("seal: payload is not a JSON object")
	}
	claims["iat"] = now.Unix()
	claims["exp"] = now.Add(maxAge).Unix()
	plaintext, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}

	enc, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.DIRECT, Key: keyFor(secret)}, nil)
	if err != nil {
		return "", err
	}
	obj, err := enc.Encrypt(plaintext)
	if err != nil {
		return "", err
	}
	return obj.CompactSerialize()
}

// Unseal decrypts value into out and reports whether it could: false for a
// value this secret did not seal, one that was altered, or one past its exp.
func Unseal(value, secret string, out any, now time.Time) bool {
	obj, err := jose.ParseEncryptedCompact(value, []jose.KeyAlgorithm{jose.DIRECT}, []jose.ContentEncryption{jose.A256GCM})
	if err != nil {
		return false
	}
	plaintext, err := obj.Decrypt(keyFor(secret))
	if err != nil {
		return false
	}
	var claims map[string]any
	if err := json.Unmarshal(plaintext, &claims); err != nil {
		return false
	}
	exp, ok := jwtverify.NumericDate(claims["exp"])
	if !ok || !now.Before(exp) {
		return false
	}
	return json.Unmarshal(plaintext, out) == nil
}
