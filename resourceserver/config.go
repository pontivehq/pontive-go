package resourceserver

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	pontive "github.com/pontivehq/pontive-go"
)

// ErrInvalidConfig is wrapped by every configuration error New returns.
var ErrInvalidConfig = errors.New("resourceserver: invalid configuration")

// DefaultLeeway is the clock skew allowed on exp and nbf.
const DefaultLeeway = 60 * time.Second

// DefaultToolCallBodyLimit bounds the body RequireToolScopes reads.
const DefaultToolCallBodyLimit = 16 << 20

// Config is what a resource server needs. Issuers and Resource are required;
// every other field's zero value is @pontive/server's default.
type Config struct {
	// Issuers are the instance's issuers: its auth domain, such as
	// https://acme.auth.us.pontive.app, and any custom domain beside it. A
	// token from any of them is accepted, and each is listed in the metadata's
	// authorization_servers.
	Issuers []string
	// Resource is the API's identifier, exactly as registered. Tokens must
	// carry it in aud, and it is the metadata's resource. When it is an
	// http(s) URL the metadata is served under its origin (RFC 9728 §3.1).
	Resource string
	// Scopes are the API's scopes, for scopes_supported, in the management
	// API's JSON shape so the dashboard's can be pasted as they are. A scope's
	// Tools are the MCP tools a token holding it may call (pontive-spec 44 §12).
	// ScopeKeys builds them from keys alone.
	Scopes []Scope
	// UnlistedTools is what AuthorizeTool does with a tool no scope lists:
	// UnlistedToolsDeny (the default) refuses it with a 403 that names no
	// scope; UnlistedToolsAllow lets any valid token call it.
	UnlistedTools UnlistedTools
	// ResourceName is the metadata's resource_name.
	ResourceName string
	// ResourceDocumentation is the metadata's resource_documentation.
	ResourceDocumentation string
	// LogoURI is the metadata's logo_uri.
	LogoURI string
	// MetadataFetch reads the metadata from Pontive instead of building it from
	// this configuration, for an API whose scopes and display fields are kept
	// in the dashboard. Fetched on first use and cached for five minutes. When
	// no configured scope lists tools, the tool map is read from the same API.
	MetadataFetch *MetadataFetch
	// AuthorizationServerMetadataProxy also serves
	// /.well-known/oauth-authorization-server, proxying the first issuer's own
	// document, for older MCP clients that ask the resource server for it.
	AuthorizationServerMetadataProxy bool
	// Leeway is the clock skew allowed on exp and nbf. DefaultLeeway when zero;
	// a negative value allows none.
	Leeway time.Duration
	// Algorithms are the accepted signature algorithms: RS256, PS256 and ES256
	// when empty. none and HMAC are refused whatever this says.
	Algorithms []string
	// HTTPClient fetches discovery, keys and metadata. A client with a
	// 10-second timeout when nil.
	HTTPClient *http.Client
	// Logger receives configuration drift and fetch failures. slog.Default()
	// when nil.
	Logger *slog.Logger
	// ToolCallBodyLimit bounds the request body RequireToolScopes reads.
	// DefaultToolCallBodyLimit when zero.
	ToolCallBodyLimit int64

	// now is the clock, for tests.
	now func() time.Time
}

// UnlistedTools says what to do with an MCP tool no scope lists.
type UnlistedTools string

// The UnlistedTools values.
const (
	UnlistedToolsDeny  UnlistedTools = "deny"
	UnlistedToolsAllow UnlistedTools = "allow"
)

// Scope is an API scope as the management API returns it (GET
// /v1/apis/{api_id}, pontive-spec 44 §5). Only Key and Tools are read here.
type Scope struct {
	Key         string `json:"key"`
	Description string `json:"description,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
	Origin      string `json:"origin,omitempty"`
	Tools       []Tool `json:"tools,omitempty"`
}

// Tool is an MCP tool a scope covers. Only Name is read here.
type Tool struct {
	// Name is the MCP tool name, as tools/call sends it.
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	ReadOnly    bool   `json:"read_only,omitempty"`
	Destructive bool   `json:"destructive,omitempty"`
}

// ScopeKeys builds scopes from their keys alone.
func ScopeKeys(keys ...string) []Scope {
	out := make([]Scope, len(keys))
	for i, k := range keys {
		out[i] = Scope{Key: k}
	}
	return out
}

// MetadataFetch is where the metadata and the tool map are read from Pontive.
type MetadataFetch struct {
	// APIID is the API's id (api_…).
	APIID string
	// Credential is accepted by the management API for GET
	// /v1/apis/{api_id}/resource-metadata (and GET /v1/apis/{api_id}, with
	// sys:api:read, for the tool map). Client credentials are exchanged at
	// the first issuer.
	Credential pontive.Credential
	// ManagementURL is the management API's origin in the instance's region,
	// such as https://api.us.pontive.com. A /v1, /mgmt or /mgmt/v1 suffix is
	// dropped.
	ManagementURL string
}

// ProtectedResourceMetadata is the protected resource metadata document
// (RFC 9728; pontive-spec 44 §9).
type ProtectedResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	ScopesSupported        []string `json:"scopes_supported,omitempty"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
	ResourceName           string   `json:"resource_name,omitempty"`
	ResourceDocumentation  string   `json:"resource_documentation,omitempty"`
	LogoURI                string   `json:"logo_uri,omitempty"`
}

// BearerOptions are what a route needs of a token beyond its being valid.
// Every listed scope, role and permission must be held.
type BearerOptions struct {
	// Scopes must all be granted; a miss is 403 insufficient_scope naming them.
	Scopes []string
	// Roles must all be held; a miss is 403 insufficient_permission.
	Roles []string
	// Permissions must all be held; a miss is 403 insufficient_permission.
	Permissions []string
}

func firstOptions(opts []BearerOptions) BearerOptions {
	if len(opts) == 0 {
		return BearerOptions{}
	}
	return opts[0]
}
