// Package authz asks Pontive whether a verified principal may act on a
// resource (pontive-spec 20), in the OpenID AuthZEN Authorization API 1.0's
// shapes: POST /access/v1/evaluation, /access/v1/evaluations and
// /access/v1/search/resource on the instance's region's authz host.
//
// Pass the [resourceserver.Principal] the resource server verified, never an
// id taken from it. For a delegated principal (an agent acting for a user) the
// client sends the raw token, and Pontive derives the user and the agent from
// it and answers for the intersection of the two. Checking by Sub would answer
// for the user alone, wider than the agent may act; this client never does.
// Any other principal is checked by subject, as itself.
//
// Scopes: Pontive does not interpret scopes in a check. Pass
// CheckOptions.Scopes and the client applies your API's scope conjunct: the
// answer is allowed only when the token was granted every one of them.
//
// A denied check is not an error: it is false. A refused request is an
// [*Error] with the authz host's status and code.
//
// [resourceserver.Principal]: https://pkg.go.dev/github.com/pontivehq/pontive-go/resourceserver#Principal
package authz

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/internal/mgmt"
	"github.com/pontivehq/pontive-go/internal/urlx"
	"github.com/pontivehq/pontive-go/resourceserver"
)

const (
	// MaxBatchItems is the most evaluations per AuthZEN evaluations request.
	MaxBatchItems = 100
	// DefaultFilterThreshold is FilterAccessible's default: up to 100 distinct
	// ids are checked by batch, one request.
	DefaultFilterThreshold = MaxBatchItems
	// DefaultMaxListed is FilterAccessible's default cap on a listing: 100
	// pages of 100.
	DefaultMaxListed = 10_000
	// AlwaysList as FilterOptions.Threshold filters by listing, whatever the
	// candidate count.
	AlwaysList = -1
	// AlwaysCheck as FilterOptions.Threshold filters by batch check, whatever
	// the candidate count.
	AlwaysCheck = math.MaxInt

	listPageSize     = 100
	maxResponseBytes = 8 << 20
)

// Error codes the authz host answers with, for errors.Is on an *Error.
var (
	// ErrInvalidToken: the delegated token expired, is another instance's, or
	// does not verify. Obtain it again.
	ErrInvalidToken = errors.New("authz: invalid_token")
	// ErrActorInvalid and ErrActorRefused are the delegated refusals of the agent.
	ErrActorInvalid = errors.New("authz: actor_invalid")
	ErrActorRefused = errors.New("authz: actor_refused")
	// ErrDelegatedPermissionRequired: a delegated listing needs a permission.
	ErrDelegatedPermissionRequired = errors.New("authz: delegated_permission_required")
	// ErrForbidden: the credential lacks sys:authz:check (any 403).
	ErrForbidden = errors.New("authz: forbidden")
	// ErrListingTooLarge is matched by a *ListingTooLargeError.
	ErrListingTooLarge = errors.New("authz: listing too large")
	// ErrInvalidConfig is wrapped by every configuration error New returns.
	ErrInvalidConfig = errors.New("authz: invalid configuration")
)

// Error is a refused authorization request.
type Error struct {
	Status  int
	Code    string
	Message string
}

func (e *Error) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("authz %d %s: %s", e.Status, e.Code, e.Message)
	}
	return fmt.Sprintf("authz %d: %s", e.Status, e.Message)
}

// Is matches the sentinel of the error's code.
func (e *Error) Is(target error) bool {
	switch target {
	case ErrInvalidToken:
		return e.Code == "invalid_token"
	case ErrActorInvalid:
		return e.Code == "actor_invalid"
	case ErrActorRefused:
		return e.Code == "actor_refused"
	case ErrDelegatedPermissionRequired:
		return e.Code == "delegated_permission_required"
	case ErrForbidden:
		return e.Status == http.StatusForbidden
	}
	return false
}

// ListingTooLargeError is a listing that reaches more resources than
// FilterAccessible will page through. Filter fewer candidates, or pass
// Threshold AlwaysCheck.
type ListingTooLargeError struct {
	ResourceType string
	MaxListed    int
}

func (e *ListingTooLargeError) Error() string {
	return fmt.Sprintf("authz: the principal reaches more than %d %s resources; filter fewer candidates, or check them by batch (Threshold: AlwaysCheck)", e.MaxListed, e.ResourceType)
}

// Is matches ErrListingTooLarge.
func (e *ListingTooLargeError) Is(target error) bool { return target == ErrListingTooLarge }

// Resource is the object a permission is checked on: an organization (type
// org), a resource of a custom type, or the root (the instance id).
type Resource struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// CheckItem is one check of a batch.
type CheckItem struct {
	Permission string
	Resource   Resource
}

// CheckOptions are a check's optional parts.
type CheckOptions struct {
	// Scopes the token must have been granted as well; the answer is a deny
	// without any one of them.
	Scopes []string
}

// ListParams select a listing.
type ListParams struct {
	// ResourceType is the resource type key (org for organizations). Required.
	ResourceType string
	// Permission narrows the listing to where the principal holds it. Required
	// for a delegated principal.
	Permission string
	// OrganizationID narrows the listing to one organization's resources.
	OrganizationID string
	// PageToken is the previous page's NextPageToken; empty for the first.
	PageToken string
	// Limit is the page's size, 1 to 100; the server's default when zero.
	Limit int
}

// AccessibleResource is one resource the principal can reach.
type AccessibleResource struct {
	Object         string            `json:"object,omitempty"`
	ID             string            `json:"id"`
	ResourceType   string            `json:"resource_type"`
	ExternalID     string            `json:"external_id,omitempty"`
	Name           string            `json:"name"`
	Metadata       map[string]string `json:"metadata,omitempty"`
	OrganizationID string            `json:"organization_id,omitempty"`
	Parent         *struct {
		ResourceID   string `json:"resource_id"`
		ResourceType string `json:"resource_type"`
	} `json:"parent,omitempty"`
	Slug   string `json:"slug,omitempty"`
	Status string `json:"status,omitempty"`
	// Roles are the role keys held there; for a delegated principal, the keys
	// both the user and the agent hold.
	Roles []string `json:"roles"`
	// ViaDescendant: listed only because something below it is reachable. It
	// grants nothing itself.
	ViaDescendant bool `json:"via_descendant,omitempty"`
	// CreatedAt and UpdatedAt are RFC 3339 timestamps, as the server sends them.
	CreatedAt string `json:"created_at,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

// Page is a page of a listing.
type Page struct {
	Data []AccessibleResource
	// NextPageToken is the next page's PageToken; empty on the last page.
	NextPageToken string
	// Total is how many resources the principal reaches in all, when the
	// server says (else -1).
	Total int
}

// Config is what an authorization client needs. ManagementURL and Credential
// are required.
type Config struct {
	// ManagementURL is the management API's origin in the instance's region,
	// such as https://api.us.pontive.com: the audience a client-credentials
	// exchange asks a token for, and where the authz host is derived from. A
	// /v1, /mgmt or /mgmt/v1 suffix is dropped.
	ManagementURL string
	// AuthzURL is the authz host, AuthZEN's decision point. Default:
	// ManagementURL with its leading api. label replaced by authz.
	// (https://authz.us.pontive.com), or ManagementURL itself when it has none.
	AuthzURL string
	// Credential holds sys:authz:check in the instance: a secret key or
	// management token, a function returning one, or a service account's
	// client credentials (exchanged at Issuer).
	Credential pontive.Credential
	// Issuer is the instance's issuer; required for client credentials.
	Issuer string
	// HTTPClient calls the authz host. A client with a 10-second timeout when nil.
	HTTPClient *http.Client
	// Logger is slog.Default() when nil.
	Logger *slog.Logger
}

// Client checks permissions for verified principals. Safe for concurrent use.
type Client struct {
	base   string
	tokens *mgmt.TokenSource
	client *http.Client
}

// AuthzURLFor is the authz host for a management API origin
// (api-route-review D11): https://api.us.pontive.com/v1 →
// https://authz.us.pontive.com.
func AuthzURLFor(managementURL string) string {
	base := mgmt.Base(managementURL)
	u, ok := urlx.ParseAbsolute(base)
	if !ok || !strings.HasPrefix(strings.ToLower(u.Hostname()), "api.") {
		return base
	}
	u.Host = "authz." + u.Host[len("api."):]
	return urlx.TrimSlash(urlx.Origin(u) + u.EscapedPath())
}

// New returns an authorization client.
func New(cfg Config) (*Client, error) {
	if cfg.ManagementURL == "" {
		return nil, fmt.Errorf("%w: ManagementURL is required", ErrInvalidConfig)
	}
	if cfg.Credential == nil {
		return nil, fmt.Errorf("%w: Credential is required", ErrInvalidConfig)
	}
	if _, ok := cfg.Credential.(pontive.ClientCredentials); ok && cfg.Issuer == "" {
		return nil, fmt.Errorf("%w: client credentials need the Issuer to exchange them at", ErrInvalidConfig)
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	authzURL := AuthzURLFor(cfg.ManagementURL)
	if cfg.AuthzURL != "" {
		authzURL = urlx.TrimSlash(cfg.AuthzURL)
	}
	return &Client{
		base:   authzURL + "/access/v1",
		tokens: mgmt.NewTokenSource(cfg.Credential, cfg.ManagementURL, urlx.TrimSlash(cfg.Issuer), client, logger),
		client: client,
	}, nil
}

// request POSTs a JSON body: every AuthZEN call is a POST, so a token never
// goes in a URL, where proxies and access logs keep it.
func (c *Client) request(ctx context.Context, path string, body, out any) error {
	token, err := c.tokens.Token(ctx)
	if err != nil {
		return err
	}
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", pontive.UserAgent)
	res, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes))
	if err != nil {
		return err
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		code, message := refusal(raw)
		if message == "" {
			message = fmt.Sprintf("authorization request failed: %d", res.StatusCode)
		}
		return &Error{Status: res.StatusCode, Code: code, Message: message}
	}
	return json.Unmarshal(raw, out)
}

// refusal reads a refusal's code and message. The authz host answers
// {error: {code, message}}; an OAuth-style {error, error_description} and a
// flat {code, message} are read too.
func refusal(raw []byte) (code, message string) {
	var body map[string]any
	if json.Unmarshal(raw, &body) != nil {
		return "", ""
	}
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	if e, ok := body["error"].(map[string]any); ok {
		return str(e, "code"), str(e, "message")
	}
	code = str(body, "error")
	if code == "" {
		code = str(body, "code")
	}
	message = str(body, "error_description")
	if message == "" {
		message = str(body, "message")
	}
	return code, message
}

type subject struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// subjectOf is the AuthZEN subject: the token for a delegated principal,
// which Pontive evaluates as the (user, agent) pair; the principal by its
// kind and id otherwise.
func subjectOf(p *resourceserver.Principal) subject {
	if p.IsDelegated {
		return subject{Type: "token", ID: p.Token}
	}
	return subject{Type: string(p.Kind), ID: p.Sub}
}

func evaluationOf(item CheckItem) map[string]any {
	return map[string]any{
		"action":   map[string]string{"name": item.Permission},
		"resource": item.Resource,
	}
}

type decision struct {
	Decision bool `json:"decision"`
	Context  struct {
		Principal *struct {
			Scope string `json:"scope"`
		} `json:"principal"`
	} `json:"context"`
}

// grantedScopes are the scopes an answer is held to: for a check by token,
// those of the principal Pontive verified and echoed (the verified token's own
// when the answer echoes none); otherwise the verified token's.
func grantedScopes(p *resourceserver.Principal, d decision) []string {
	if p.IsDelegated && d.Context.Principal != nil {
		return strings.Fields(d.Context.Principal.Scope)
	}
	return p.Scopes
}

func hasScopes(granted, required []string) bool {
	for _, s := range required {
		if !slices.Contains(granted, s) {
			return false
		}
	}
	return true
}

func scopesOf(opts []CheckOptions) []string {
	if len(opts) == 0 {
		return nil
	}
	return opts[0].Scopes
}

// Check reports whether the principal holds permission on resource.
func (c *Client) Check(ctx context.Context, p *resourceserver.Principal, permission string, resource Resource, opts ...CheckOptions) (bool, error) {
	body := evaluationOf(CheckItem{Permission: permission, Resource: resource})
	body["subject"] = subjectOf(p)
	var d decision
	if err := c.request(ctx, "/evaluation", body, &d); err != nil {
		return false, err
	}
	return d.Decision && hasScopes(grantedScopes(p, d), scopesOf(opts)), nil
}

// CheckBatch answers every item, in order. It sends 100 evaluations per
// request; each item counts as one check.
func (c *Client) CheckBatch(ctx context.Context, p *resourceserver.Principal, items []CheckItem, opts ...CheckOptions) ([]bool, error) {
	out := make([]bool, 0, len(items))
	for chunk := range slices.Chunk(items, MaxBatchItems) {
		evals := make([]map[string]any, len(chunk))
		for i, item := range chunk {
			evals[i] = evaluationOf(item)
		}
		var res struct {
			Evaluations []decision `json:"evaluations"`
		}
		err := c.request(ctx, "/evaluations", map[string]any{
			"subject":     subjectOf(p),
			"evaluations": evals,
			"options":     map[string]string{"evaluations_semantic": "execute_all"},
		}, &res)
		if err != nil {
			return nil, err
		}
		if len(res.Evaluations) != len(chunk) {
			return nil, &Error{Status: http.StatusBadGateway, Message: fmt.Sprintf("evaluations answered %d of %d items", len(res.Evaluations), len(chunk))}
		}
		for _, d := range res.Evaluations {
			out = append(out, d.Decision && hasScopes(grantedScopes(p, d), scopesOf(opts)))
		}
	}
	return out, nil
}

// ListAccessible lists the resources of one type the principal can reach, a
// page at a time.
func (c *Client) ListAccessible(ctx context.Context, p *resourceserver.Principal, params ListParams, opts ...CheckOptions) (*Page, error) {
	if params.ResourceType == "" {
		return nil, errors.New("authz: ListAccessible needs a ResourceType")
	}
	if p.IsDelegated && params.Permission == "" {
		// A pair holding different roles has no single reach; the server
		// refuses it too.
		return nil, &Error{Status: http.StatusBadRequest, Code: "delegated_permission_required", Message: "a delegated listing needs a permission"}
	}
	// Without the API's scopes the token reaches nothing here: ask nothing.
	if !hasScopes(p.Scopes, scopesOf(opts)) {
		return &Page{Data: []AccessibleResource{}, Total: -1}, nil
	}

	body := map[string]any{
		"subject":  subjectOf(p),
		"resource": map[string]string{"type": params.ResourceType},
	}
	if params.Permission != "" {
		body["action"] = map[string]string{"name": params.Permission}
	}
	if params.OrganizationID != "" {
		body["context"] = map[string]string{"organization_id": params.OrganizationID}
	}
	page := map[string]any{}
	if params.PageToken != "" {
		page["token"] = params.PageToken
	}
	if params.Limit != 0 {
		page["limit"] = params.Limit
	}
	if len(page) > 0 {
		body["page"] = page
	}

	var res struct {
		Results []struct {
			Type       string          `json:"type"`
			ID         string          `json:"id"`
			Properties json.RawMessage `json:"properties"`
		} `json:"results"`
		Page *struct {
			NextToken string `json:"next_token"`
			Total     *int   `json:"total"`
		} `json:"page"`
	}
	if err := c.request(ctx, "/search/resource", body, &res); err != nil {
		return nil, err
	}

	out := &Page{Data: make([]AccessibleResource, 0, len(res.Results)), Total: -1}
	for _, r := range res.Results {
		if r.ID == "" {
			continue
		}
		var item AccessibleResource
		if len(r.Properties) > 0 {
			_ = json.Unmarshal(r.Properties, &item)
		}
		item.ID = r.ID
		item.ResourceType = r.Type
		if item.ResourceType == "" {
			item.ResourceType = params.ResourceType
		}
		if item.Roles == nil {
			item.Roles = []string{}
		}
		out.Data = append(out.Data, item)
	}
	if res.Page != nil {
		out.NextPageToken = res.Page.NextToken
		if res.Page.Total != nil {
			out.Total = *res.Page.Total
		}
	}
	return out, nil
}

// FilterOptions select what FilterAccessible keeps.
type FilterOptions struct {
	// ResourceType is the items' resource type key, such as doc. Required.
	ResourceType string
	// Permission is what an item needs to be kept, such as doc:read. Required.
	Permission string
	// Scopes the token must have been granted as well.
	Scopes []string
	// Threshold is the most distinct ids checked by batch; more are filtered
	// by listing. DefaultFilterThreshold when zero; AlwaysList and AlwaysCheck
	// force one way.
	Threshold int
	// MaxListed is the most resources a listing may return before
	// FilterAccessible gives up with a *ListingTooLargeError.
	// DefaultMaxListed when zero.
	MaxListed int
}

// FilterAccessible keeps the items the principal may access, in their order:
// a retrieval set (documents or chunks for a RAG step) filtered to what the
// principal holds Permission on. idOf names each item's resource id; an item
// without one ("") is excluded, and items sharing an id (chunks of one
// document) are checked once and kept or dropped together.
//
// Up to Threshold distinct ids are checked with CheckBatch; above it, the
// principal's reach is listed with ListAccessible and the items filtered
// locally. A delegated principal is evaluated as the pair, by token, either
// way.
func FilterAccessible[T any](ctx context.Context, c *Client, p *resourceserver.Principal, items []T, idOf func(T) string, opts FilterOptions) ([]T, error) {
	if opts.ResourceType == "" {
		return nil, errors.New("authz: FilterAccessible needs a ResourceType")
	}
	if opts.Permission == "" {
		return nil, errors.New("authz: FilterAccessible needs a Permission")
	}
	threshold := opts.Threshold
	if threshold == 0 {
		threshold = DefaultFilterThreshold
	}
	maxListed := opts.MaxListed
	if maxListed <= 0 {
		maxListed = DefaultMaxListed
	}
	scoped := CheckOptions{Scopes: opts.Scopes}

	// Distinct ids, first-seen order; an item without one is never asked about.
	var ids []string
	seen := map[string]bool{}
	for _, item := range items {
		if id := idOf(item); id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return []T{}, nil
	}

	allowed := map[string]bool{}
	if len(ids) <= threshold {
		checks := make([]CheckItem, len(ids))
		for i, id := range ids {
			checks[i] = CheckItem{Permission: opts.Permission, Resource: Resource{Type: opts.ResourceType, ID: id}}
		}
		answers, err := c.CheckBatch(ctx, p, checks, scoped)
		if err != nil {
			return nil, err
		}
		for i, ok := range answers {
			if ok {
				allowed[ids[i]] = true
			}
		}
	} else {
		listed := 0
		token := ""
		for {
			page, err := c.ListAccessible(ctx, p, ListParams{
				ResourceType: opts.ResourceType,
				Permission:   opts.Permission,
				Limit:        listPageSize,
				PageToken:    token,
			}, scoped)
			if err != nil {
				return nil, err
			}
			if page.Total > maxListed {
				return nil, &ListingTooLargeError{ResourceType: opts.ResourceType, MaxListed: maxListed}
			}
			listed += len(page.Data)
			if listed > maxListed {
				return nil, &ListingTooLargeError{ResourceType: opts.ResourceType, MaxListed: maxListed}
			}
			for _, r := range page.Data {
				// An ancestor listed only because something below it is
				// reachable grants nothing.
				if !r.ViaDescendant {
					allowed[r.ID] = true
				}
			}
			if len(page.Data) == 0 || page.NextPageToken == "" {
				break
			}
			token = page.NextPageToken
		}
	}

	out := make([]T, 0, len(items))
	for _, item := range items {
		if id := idOf(item); id != "" && allowed[id] {
			out = append(out, item)
		}
	}
	return out, nil
}
