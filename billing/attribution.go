package billing

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourceserver"
)

// ActorType is the kind of actor that used (pontive-spec 33, Actor
// attribution).
type ActorType string

// The actor types.
const (
	ActorUser           ActorType = "user"            // user_…
	ActorAgent          ActorType = "agent"           // agt_…
	ActorServiceAccount ActorType = "service_account" // sa_…
	ActorSecretKey      ActorType = "secret_key"      // apikey_…
	// ActorExternal is an actor of your own, by your id for it.
	ActorExternal ActorType = "external"
)

// The id prefixes that tell a token's subject and actor apart (pontive-spec 50).
const (
	userPrefix           = "user_"
	agentPrefix          = "agt_"
	serviceAccountPrefix = "sa_"
)

// Actor is who used.
type Actor struct {
	Type ActorType
	ID   string
	// Instance is an agent's running copy; only for ActorAgent.
	Instance string
}

// ActorRef names a person an actor acted for, or the service account that
// relayed a call.
type ActorRef struct {
	Type ActorType
	ID   string
}

// Attribution is who used, beside the Customer who pays (pontive-spec 33,
// Actor attribution). Each field is optional; an event with no Actor is
// unattributed. The ingest host checks each field's form and never refuses
// usage for it: a broken field is dropped with an invalid_actor warning.
type Attribution struct {
	// Actor is who used.
	Actor *Actor
	// OnBehalfOf is the person an agent, a service account or an external
	// actor acted for.
	OnBehalfOf *ActorRef
	// ThirdPartyClientID is the app_… id of the third-party client a user's
	// call came through.
	ThirdPartyClientID string
	// Via is the service account that relayed a user's call.
	Via *ActorRef
}

// AttributionOf is who a verified token's usage is attributed to, by
// pontive-spec 33's fromToken table, from the principal's subject and actor
// id prefixes:
//
//   - a user's token: the user, with the third-party client it was issued to
//     (Principal.ThirdPartyClient);
//   - an agent's own token: the agent, with its running copy
//     (Principal.AgentInstance);
//   - a service account's own token: the service account;
//   - a token delegated to an agent (act.sub an agt_…): the agent, with act's
//     running copy, on behalf of the user;
//   - a call a service account relayed (act.sub an sa_…): the user, with the
//     third-party client the exchange copied, via the service account.
//
// Any other token, or a nil principal, is unattributed. management-api fills
// its own end-user check by the same table.
func AttributionOf(p *resourceserver.Principal) Attribution {
	if p == nil || p.Sub == "" {
		return Attribution{}
	}
	client := ""
	if p.ThirdPartyClient != nil {
		client = p.ThirdPartyClient.ID
	}

	if act := p.Actor; act != nil {
		switch {
		case strings.HasPrefix(act.Sub, agentPrefix):
			return Attribution{
				Actor:      &Actor{Type: ActorAgent, ID: act.Sub, Instance: act.AgentInstance},
				OnBehalfOf: &ActorRef{Type: ActorUser, ID: p.Sub},
			}
		case strings.HasPrefix(act.Sub, serviceAccountPrefix):
			return Attribution{
				Actor:              &Actor{Type: ActorUser, ID: p.Sub},
				ThirdPartyClientID: client,
				Via:                &ActorRef{Type: ActorServiceAccount, ID: act.Sub},
			}
		default:
			return Attribution{}
		}
	}

	switch {
	case strings.HasPrefix(p.Sub, userPrefix):
		return Attribution{Actor: &Actor{Type: ActorUser, ID: p.Sub}, ThirdPartyClientID: client}
	case strings.HasPrefix(p.Sub, agentPrefix):
		return Attribution{Actor: &Actor{Type: ActorAgent, ID: p.Sub, Instance: p.AgentInstance}}
	case strings.HasPrefix(p.Sub, serviceAccountPrefix):
		return Attribution{Actor: &Actor{Type: ActorServiceAccount, ID: p.Sub}}
	default:
		return Attribution{}
	}
}

// TokenOptions are FromToken's options.
type TokenOptions struct {
	// CustomerID is the cus_… id of the Customer that pays, whatever the token
	// carries: for a token outside any organization, such as an agent's or a
	// service account's own, or to bill another Customer on purpose. The
	// attribution still comes from the token. Default: the token's
	// organization's Customer.
	CustomerID string
}

// fromToken is what FromToken read from a principal: who used, and how to
// find who pays.
type fromToken struct {
	attribution Attribution
	customerID  string
	orgID       string
}

func newFromToken(p *resourceserver.Principal, opts []TokenOptions) fromToken {
	t := fromToken{attribution: AttributionOf(p)}
	if len(opts) > 0 {
		t.customerID = opts[0].CustomerID
	}
	if p != nil {
		t.orgID = p.OrgID
	}
	return t
}

// payer is who pays, as a check or a consume names it: the caller's
// CustomerID, else the token's organization as the subject billing resolves
// to its Customer in the same call, else ErrCustomerUnresolved.
func (t fromToken) payer() (customerID *string, subject *management.EntitlementSubjectInput, err error) {
	switch {
	case t.customerID != "":
		return management.Ptr(t.customerID), nil, nil
	case t.orgID != "":
		return nil, &management.EntitlementSubjectInput{Type: management.Ptr(subjectOrganization), ID: management.Ptr(t.orgID)}, nil
	default:
		return nil, nil, fmt.Errorf("%w: the token names no organization; pass TokenOptions.CustomerID", ErrCustomerUnresolved)
	}
}

// unresolved is a check's or a consume's error, ErrCustomerUnresolved when
// billing found no Customer for the token's organization.
func (t fromToken) unresolved(err error) error {
	var apiErr *management.APIError
	if t.customerID == "" && errors.As(err, &apiErr) && apiErr.Code == codeCustomerNotFound {
		return fmt.Errorf("%w: the organization %s has no Customer; create it, or pass TokenOptions.CustomerID: %w", ErrCustomerUnresolved, t.orgID, err)
	}
	return err
}

// customer is who pays: the caller's CustomerID, else the token's
// organization's Customer, else ErrCustomerUnresolved.
func (t fromToken) customer(ctx context.Context, c *Client) (string, error) {
	if t.customerID != "" {
		return t.customerID, nil
	}
	if t.orgID == "" {
		return "", fmt.Errorf("%w: the token names no organization; pass TokenOptions.CustomerID", ErrCustomerUnresolved)
	}
	return c.customers.of(ctx, t.orgID)
}

// The attribution in the generated request types.

func (a *Actor) input() *management.ActorInput {
	if a == nil {
		return nil
	}
	in := &management.ActorInput{Type: management.Ptr(string(a.Type)), ID: management.Ptr(a.ID)}
	if a.Instance != "" {
		in.Instance = management.Ptr(a.Instance)
	}
	return in
}

func (r *ActorRef) input() *management.ActorRefInput {
	if r == nil {
		return nil
	}
	return &management.ActorRefInput{Type: management.Ptr(string(r.Type)), ID: management.Ptr(r.ID)}
}

// optional leaves an empty string out of the request.
func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// deref reads a string the API may answer null, null as "".
func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
