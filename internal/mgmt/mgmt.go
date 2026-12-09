// Package mgmt turns a pontive.Credential into management API bearer tokens,
// and spells the management API's base the way every Pontive SDK does.
package mgmt

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/internal/flight"
	"github.com/pontivehq/pontive-go/internal/oidc"
	"github.com/pontivehq/pontive-go/internal/urlx"
)

var versionSuffix = regexp.MustCompile(`/(mgmt(/v1)?|v1)$`)

var secretKeyRe = regexp.MustCompile(`^pontive_sk_(?:sandbox_)?([a-z]{2})_`)

// SecretKeyRegion is the region a secret key names, pontive_sk_us_… or
// pontive_sk_sandbox_us_… → us, or "" for a value that is not a secret key.
func SecretKeyRegion(key string) string {
	if m := secretKeyRe.FindStringSubmatch(strings.TrimSpace(key)); m != nil {
		return m[1]
	}
	return ""
}

var issuerRe = regexp.MustCompile(`(?i)\.auth\.([a-z0-9]+)\.`)

// IssuerRegion is the region a Pontive auth domain names
// (acme.auth.us.pontive.app → us), or "".
func IssuerRegion(issuer string) string {
	u, ok := urlx.ParseAbsolute(issuer)
	if !ok {
		return ""
	}
	if m := issuerRe.FindStringSubmatch("." + u.Hostname()); m != nil {
		return strings.ToLower(m[1])
	}
	return ""
}

// Base is the management API's base for a configured URL: its origin and any
// gateway path, without a trailing slash and without a /v1, /mgmt or /mgmt/v1
// suffix (api-route-review D12). Query and fragment are dropped.
func Base(managementURL string) string {
	raw := strings.TrimSpace(managementURL)
	base := raw
	if u, ok := urlx.ParseAbsolute(raw); ok {
		base = urlx.Origin(u) + u.EscapedPath()
	}
	return versionSuffix.ReplaceAllString(strings.TrimRight(base, "/"), "")
}

// TokenSource returns bearer tokens for one credential.
type TokenSource struct {
	credential    pontive.Credential
	managementURL string
	provider      *oidc.Provider
	now           func() time.Time

	mu       sync.Mutex
	cached   string
	until    time.Time
	exchange flight.Group[struct{}, string]
}

// NewTokenSource returns a token source. issuer is needed only for client
// credentials, which are exchanged there.
func NewTokenSource(credential pontive.Credential, managementURL, issuer string, client *http.Client, logger *slog.Logger) *TokenSource {
	ts := &TokenSource{credential: credential, managementURL: managementURL, now: time.Now}
	if issuer != "" {
		ts.provider = oidc.New(issuer, client, logger, nil)
	}
	return ts
}

// Token returns a bearer token: the secret key as it is, the function's
// answer, or a client-credentials token reused until a minute before it
// expires.
func (t *TokenSource) Token(ctx context.Context) (string, error) {
	switch c := t.credential.(type) {
	case pontive.SecretKey:
		if c == "" {
			return "", errors.New("pontive: the secret key is empty")
		}
		return string(c), nil
	case pontive.TokenFunc:
		if c == nil {
			return "", errors.New("pontive: the token function is nil")
		}
		return c(ctx)
	case pontive.ClientCredentials:
		return t.clientCredentials(ctx, c)
	case nil:
		return "", errors.New("pontive: no credential configured")
	default:
		return "", errors.New("pontive: unknown credential type")
	}
}

func (t *TokenSource) clientCredentials(ctx context.Context, c pontive.ClientCredentials) (string, error) {
	t.mu.Lock()
	if t.cached != "" && t.now().Before(t.until) {
		token := t.cached
		t.mu.Unlock()
		return token, nil
	}
	t.mu.Unlock()
	if t.provider == nil {
		return "", errors.New("pontive: client credentials need the issuer to exchange them at")
	}

	return t.exchange.Do(ctx, struct{}{}, func(ctx context.Context) (string, error) {
		form := url.Values{}
		form.Set("grant_type", "client_credentials")
		form.Set("resource", pontive.ManagementAudience(t.managementURL))
		res, err := t.provider.Token(ctx, c.ClientID, c.ClientSecret, form)
		if err != nil {
			return "", err
		}
		ttl := res.ExpiresIn
		if ttl <= 0 {
			ttl = 300
		}
		t.mu.Lock()
		t.cached = res.AccessToken
		t.until = t.now().Add(time.Duration(ttl-60) * time.Second)
		t.mu.Unlock()
		return res.AccessToken, nil
	})
}

// Invalidate drops a cached client-credentials token, so the next Token
// exchanges again: for a token the API refused before it expired. It reports
// whether a new token can be had, which only client credentials can give.
func (t *TokenSource) Invalidate() bool {
	if _, ok := t.credential.(pontive.ClientCredentials); !ok {
		return false
	}
	t.mu.Lock()
	t.cached = ""
	t.until = time.Time{}
	t.mu.Unlock()
	return true
}
