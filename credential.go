package pontive

import (
	"context"
	"strings"

	"github.com/pontivehq/pontive-go/internal/urlx"
)

// A Credential is how the SDK gets a bearer token for Pontive's management API
// or its authorization host: [SecretKey], [TokenFunc] or [ClientCredentials].
type Credential interface {
	isCredential()
}

// SecretKey is a token used as it is: an instance's secret key
// (pontive_sk_…) or a management token. Keep it in a server-side environment
// variable, never in code.
type SecretKey string

// TokenFunc returns a token on every call, for a caller that manages its own.
type TokenFunc func(ctx context.Context) (string, error)

// ClientCredentials are a service account's client credentials. The SDK
// exchanges them at the issuer (client_credentials grant, with the management
// API's audience as resource) and reuses the token until a minute before it
// expires.
type ClientCredentials struct {
	ClientID     string
	ClientSecret string
}

func (SecretKey) isCredential()         {}
func (TokenFunc) isCredential()         {}
func (ClientCredentials) isCredential() {}

// ManagementAudience is the management API's audience for a configured
// management URL: its origin, such as https://api.us.pontive.com, with no path
// and no trailing slash, whatever path the URL carries (api-route-review D51).
// A value that is not an absolute URL is returned trimmed, so a token request
// for it fails visibly.
func ManagementAudience(managementURL string) string {
	raw := strings.TrimSpace(managementURL)
	u, ok := urlx.ParseAbsolute(raw)
	if !ok {
		return urlx.TrimSlash(raw)
	}
	return urlx.Origin(u)
}
