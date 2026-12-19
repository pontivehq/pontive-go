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
// Any other principal is checked by subject, as itself, except in an action
// check (below), which is by token.
//
// Scopes: Pontive does not interpret scopes in a check. Pass
// CheckOptions.Scopes and the client applies your API's scope conjunct: the
// answer is allowed only when the token was granted every one of them. The
// scopes are tested first, against the verified principal, and a token
// without one is denied with nothing asked (pontive-spec 56 D7): an action
// check never spends an approval on a call its scopes refuse.
//
// A denied check is not an error: it is false. A refused request is an
// [*Error] with the authz host's status and code. [Client.Evaluate] is
// Check with the answer in full: why a denied check was denied, its reason
// and the side of a delegation that refused, and a check the authz host did
// not answer as an [*UnavailableError], an action check's too.
//
// # Approvals
//
// A rule can require a person's approval before an agent or a third-party
// client acts (pontive-spec 51). A check that would allow such a call answers
// false with an [*ApprovalRequiredError] carrying the approval request and
// its URL; CheckBatch reports one per item ([Decision].Err), and
// FilterAccessible leaves such items out (or fails with one). Only an action
// check, Check with [CheckOptions].Approval, makes or spends an approval:
// make it right before acting, and retry it after the person approved.
//
//	ok, err := az.Check(ctx, p, "invoice_pay", authz.Resource{Type: "invoice", ID: id}, authz.CheckOptions{
//		Approval: &approval.Context{Summary: "Pay invoice INV-0042, $2,500.00 to Globex"},
//	})
//	var ar *authz.ApprovalRequiredError
//	if errors.As(err, &ar) {
//		ar.WriteResponse(w) // 403 {"error": {"code": "approval_required", "approval_url": …}}
//		return
//	}
//
// [resourceserver.Principal]: https://pkg.go.dev/github.com/pontivehq/pontive-go/resourceserver#Principal
package authz

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/approval"
	"github.com/pontivehq/pontive-go/internal/authzen"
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

	listPageSize = 100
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
	// ErrUnavailable is matched by an *UnavailableError.
	ErrUnavailable = errors.New("authz: the check was not answered")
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

// UnavailableError is a check the authz host did not decide: it refused the
// credential, failed, answered something unreadable, or could not be
// reached. The permission is not decided, so the call it guards must not
// run. Evaluate answers it for any check; Check answers an action check's
// as approval_unavailable and any other's as Err itself.
type UnavailableError struct {
	// Err is why: an *Error for an answer with a status, else the
	// network's or the decoding's error.
	Err error
}

func (e *UnavailableError) Error() string {
	return "authz: the check was not answered: " + e.Err.Error()
}

// Unwrap is the cause, so errors.Is with ErrForbidden and the other
// sentinels, and errors.As with *Error, still read it.
func (e *UnavailableError) Unwrap() error { return e.Err }

// Is matches ErrUnavailable.
func (e *UnavailableError) Is(target error) bool { return target == ErrUnavailable }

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
	// without any one of them. They are tested against the principal before
	// anything is asked, so a check they refuse costs nothing and an action
	// check spends no approval.
	Scopes []string
	// Approval, when set (even to the zero Context), makes the check an
	// action check (pontive-spec 51 §6.3): the server is about to act, so
	// Pontive may spend an approval or ask a person for one. It is checked by
	// token. Leave it nil for a check that only decides what to show: such a
	// check never makes or spends an approval. Check only; a batch is never
	// an action check.
	Approval *approval.Context
}

// Evaluation is a check's answer in full: Check's bool, and why a denied
// check was denied, so a refusal can be worded as the transactions package
// words one (transactions.AuthorizationRefusedError).
type Evaluation struct {
	// Allowed is Check's answer.
	Allowed bool
	// Reason is a denied answer's context.reason (pontive-spec 56 §5.3):
	// not_permitted, delegation_inactive or outside_organization, or an
	// approval's reason, such as approval.ReasonRequired. "" when the check
	// was allowed, when the answer named no reason, and when Scopes denied
	// it.
	Reason string
	// RefusedSide is, for not_permitted on a delegated principal, the side
	// that refused: subject, actor or both; "" otherwise.
	RefusedSide string
	// MissingScopes are the CheckOptions.Scopes the token was not granted,
	// when they denied the check: nothing was asked, or Pontive's answer
	// was held to them. Nil otherwise.
	MissingScopes []string
}

// ApprovalRequiredError is what a check answers while a person's approval is
// needed, or after one was denied or expired (pontive-spec 51 §7). It is the
// approval package's RequiredError.
type ApprovalRequiredError = approval.RequiredError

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
	// ApprovalRequired: the principal holds the listed permission here, but
	// a rule requires a person's approval before it acts (pontive-spec 51
	// §7.1). A listing never asks for one: leave the row out, or make an
	// action check (CheckOptions.Approval) for it.
	ApprovalRequired bool `json:"approval_required,omitempty"`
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
	api *authzen.Client
}

// AuthzURLFor is the authz host for a management API origin
// (api-route-review D11): https://api.us.pontive.com/v1 →
// https://authz.us.pontive.com.
func AuthzURLFor(managementURL string) string { return authzen.URLFor(managementURL) }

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
	return &Client{api: authzen.New(authzURL, cfg.ManagementURL, cfg.Issuer, cfg.Credential, client, logger)}, nil
}

// request POSTs a JSON body; a refusal is an *Error.
func (c *Client) request(ctx context.Context, path string, body, out any) error {
	return refusalError(c.api.Post(ctx, path, body, out))
}

func refusalError(err error) error {
	var refused *authzen.Refusal
	if errors.As(err, &refused) {
		return &Error{Status: refused.Status, Code: refused.Code, Message: refused.Message}
	}
	return err
}

// subjectOf is the AuthZEN subject: the token for a delegated principal,
// which Pontive evaluates as the (user, agent) pair, and for an action check,
// from which Pontive tells which caller it is (pontive-spec 51 §5.1: a third-
// party client's call is told from the user's own only by its token); the
// principal by its kind and id otherwise. A token goes with the API's
// identifier the resource server verified it for, as
// subject.properties.audience, so Pontive refuses a token minted for another
// API too (pontive-spec 58 §12 finding 2).
func subjectOf(p *resourceserver.Principal, action bool) authzen.Subject {
	if p.IsDelegated || (action && p.Token != "") {
		return authzen.TokenSubject(p.Token, p.Audience)
	}
	return authzen.Subject{Type: string(p.Kind), ID: p.Sub}
}

func evaluationOf(item CheckItem) map[string]any {
	return map[string]any{
		"action":   map[string]string{"name": item.Permission},
		"resource": item.Resource,
	}
}

// grantedScopes are the scopes an answer is held to: for a check by token,
// those of the principal Pontive verified and echoed (the verified token's own
// when the answer echoes none); otherwise the verified token's.
func grantedScopes(p *resourceserver.Principal, byToken bool, d *authzen.Decision) []string {
	if byToken && d.Context.Principal != nil {
		return strings.Fields(d.Context.Principal.Scope)
	}
	return p.Scopes
}

func hasScopes(granted, required []string) bool {
	return len(missingScopes(granted, required)) == 0
}

// missingScopes are the required scopes granted lacks, in order.
func missingScopes(granted, required []string) []string {
	var missing []string
	for _, s := range required {
		if !slices.Contains(granted, s) {
			missing = append(missing, s)
		}
	}
	return missing
}

func firstOptions(opts []CheckOptions) CheckOptions {
	if len(opts) == 0 {
		return CheckOptions{}
	}
	return opts[0]
}

// answer is a decision held to the scope conjunct: allowed, an
// *ApprovalRequiredError, or neither, with the reason it names. A caller
// without the API's scopes is denied outright: nobody is asked to approve
// what it could not do anyway.
func answer(p *resourceserver.Principal, byToken bool, d *authzen.Decision, item CheckItem, scopes []string) (Evaluation, error) {
	if missing := missingScopes(grantedScopes(p, byToken, d), scopes); len(missing) > 0 {
		return Evaluation{MissingScopes: missing}, nil
	}
	if d.Decision {
		return Evaluation{Allowed: true}, nil
	}
	ev := Evaluation{Reason: d.Context.Reason, RefusedSide: d.Context.RefusedSide}
	if e := d.Approval(item.Permission, item.Resource.Type, item.Resource.ID, ""); e != nil {
		return ev, e
	}
	return ev, nil
}

// Check reports whether the principal holds permission on resource.
//
// When a rule requires a person's approval for the call (pontive-spec 51), it
// answers false and an *ApprovalRequiredError carrying the approval request:
// errors.As it, send the approval URL to the caller (its WriteResponse does,
// for an HTTP API), and retry once the person approved. Pass
// CheckOptions.Approval when the server is about to act: only such an action
// check makes or spends an approval; any other check only reports it.
//
// An action check fails closed: when the authz host refuses the credential,
// fails, answers something unreadable or cannot be reached, it is an
// *ApprovalRequiredError matching approval.ErrUnavailable. Only invalid_token
// (the principal's token), actor_invalid and actor_refused stay an *Error.
// Evaluate tells such a check apart from an approval's refusal, and says
// why a denied check was denied.
func (c *Client) Check(ctx context.Context, p *resourceserver.Principal, permission string, resource Resource, opts ...CheckOptions) (bool, error) {
	ev, err := c.Evaluate(ctx, p, permission, resource, opts...)
	var unavailable *UnavailableError
	if errors.As(err, &unavailable) {
		if firstOptions(opts).Approval != nil {
			// An action check is an approval gate: it fails closed.
			return false, &ApprovalRequiredError{
				Reason: approval.ReasonUnavailable, Message: unavailable.Err.Error(),
				Action: permission, ResourceType: resource.Type, ResourceID: resource.ID,
			}
		}
		return false, unavailable.Err
	}
	return ev.Allowed, err
}

// Evaluate is Check, with the answer in full: allowed, or why not, by its
// Reason and RefusedSide, or by the MissingScopes that denied it before or
// after Pontive was asked. A denied check is not an error.
//
// Its errors are Check's, but for one: a check the authz host did not
// decide, because it refused the credential, failed, answered something
// unreadable or could not be reached, is an *UnavailableError matching
// ErrUnavailable, an action check's too, which Check answers as
// approval_unavailable. So an action check that guards a permission, not
// only an approval, can answer such a check as authorization being
// unavailable, and a refusal for approval stays an *ApprovalRequiredError,
// returned with the Evaluation of its reason.
func (c *Client) Evaluate(ctx context.Context, p *resourceserver.Principal, permission string, resource Resource, opts ...CheckOptions) (Evaluation, error) {
	o := firstOptions(opts)
	// Scopes first (pontive-spec 56 D7): a call the scope conjunct refuses
	// is never asked about, so no approval is spent or requested for it.
	if missing := missingScopes(p.Scopes, o.Scopes); len(missing) > 0 {
		return Evaluation{MissingScopes: missing}, nil
	}
	item := CheckItem{Permission: permission, Resource: resource}
	action := o.Approval != nil
	byToken := p.IsDelegated || (action && p.Token != "")
	body := evaluationOf(item)
	body["subject"] = subjectOf(p, action)
	if action {
		body["context"] = authzen.ActionContext(*o.Approval, "")
	}
	var d authzen.Decision
	if err := c.api.Post(ctx, "/evaluation", body, &d); err != nil {
		if authzen.Classify(ctx, err) == authzen.Unavailable {
			return Evaluation{}, &UnavailableError{Err: refusalError(err)}
		}
		return Evaluation{}, refusalError(err)
	}
	return answer(p, byToken, &d, item, o.Scopes)
}

// Decision is one item's answer in a batch.
type Decision struct {
	// Allowed is the item's answer.
	Allowed bool
	// Err is an *ApprovalRequiredError when the item would be allowed but for
	// a person's approval (its Request is the binding's live request, when
	// there is one); nil otherwise. A batch never makes or spends a request.
	Err error
}

// CheckBatch answers every item, in order. It sends 100 evaluations per
// request; each item counts as one check. An item that needs approval is not
// allowed, and its Err is an *ApprovalRequiredError.
func (c *Client) CheckBatch(ctx context.Context, p *resourceserver.Principal, items []CheckItem, opts ...CheckOptions) ([]Decision, error) {
	scopes := firstOptions(opts).Scopes
	out := make([]Decision, 0, len(items))
	if !hasScopes(p.Scopes, scopes) {
		// Without the API's scopes every item is denied: ask nothing.
		for range items {
			out = append(out, Decision{})
		}
		return out, nil
	}
	for chunk := range slices.Chunk(items, MaxBatchItems) {
		evals := make([]map[string]any, len(chunk))
		for i, item := range chunk {
			evals[i] = evaluationOf(item)
		}
		var res struct {
			Evaluations []authzen.Decision `json:"evaluations"`
		}
		err := c.request(ctx, "/evaluations", map[string]any{
			"subject":     subjectOf(p, false),
			"evaluations": evals,
			"options":     map[string]string{"evaluations_semantic": "execute_all"},
		}, &res)
		if err != nil {
			return nil, err
		}
		if len(res.Evaluations) != len(chunk) {
			return nil, &Error{Status: http.StatusBadGateway, Message: fmt.Sprintf("evaluations answered %d of %d items", len(res.Evaluations), len(chunk))}
		}
		for i := range res.Evaluations {
			ev, err := answer(p, p.IsDelegated, &res.Evaluations[i], chunk[i], scopes)
			out = append(out, Decision{Allowed: ev.Allowed, Err: err})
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
	if !hasScopes(p.Scopes, firstOptions(opts).Scopes) {
		return &Page{Data: []AccessibleResource{}, Total: -1}, nil
	}

	body := map[string]any{
		"subject":  subjectOf(p, false),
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
			Type             string          `json:"type"`
			ID               string          `json:"id"`
			Properties       json.RawMessage `json:"properties"`
			ApprovalRequired bool            `json:"approval_required"`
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
		item.ApprovalRequired = item.ApprovalRequired || r.ApprovalRequired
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
	// FailOnApprovalRequired: when an item would be kept but for a person's
	// approval (pontive-spec 51 §7.1), return its *ApprovalRequiredError
	// instead of leaving the item out, which is the default. Filtering never
	// makes or spends an approval; an action check (Check with
	// CheckOptions.Approval) asks for one.
	FailOnApprovalRequired bool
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
//
// An item a rule requires approval for is left out, or with
// FailOnApprovalRequired is an *ApprovalRequiredError.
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
	gated := map[string]error{}
	if len(ids) <= threshold {
		checks := make([]CheckItem, len(ids))
		for i, id := range ids {
			checks[i] = CheckItem{Permission: opts.Permission, Resource: Resource{Type: opts.ResourceType, ID: id}}
		}
		answers, err := c.CheckBatch(ctx, p, checks, scoped)
		if err != nil {
			return nil, err
		}
		for i, a := range answers {
			switch {
			case a.Allowed:
				allowed[ids[i]] = true
			case a.Err != nil:
				gated[ids[i]] = a.Err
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
				switch {
				// An ancestor listed only because something below it is
				// reachable grants nothing.
				case r.ViaDescendant:
				case r.ApprovalRequired:
					gated[r.ID] = &ApprovalRequiredError{
						Reason: approval.ReasonRequired, Action: opts.Permission,
						ResourceType: r.ResourceType, ResourceID: r.ID,
					}
				default:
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
		id := idOf(item)
		if id == "" {
			continue
		}
		if err := gated[id]; err != nil && opts.FailOnApprovalRequired {
			return nil, err
		}
		if allowed[id] {
			out = append(out, item)
		}
	}
	return out, nil
}
