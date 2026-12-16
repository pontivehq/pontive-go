package billing

import (
	"context"
	"fmt"

	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourceserver"
)

// Entitlements checks and consumes entitlements on the authz host
// (pontive-spec 39, Check, list, consume).
type Entitlements struct{ c *Client }

// FromToken decides entitlements for the principal the resource server
// verified: the check or consume names who would use, as Usage.FromToken
// does, and the Customer opts name, else the token's organization's. It
// takes the principal, never a raw token.
func (e *Entitlements) FromToken(p *resourceserver.Principal, opts ...TokenOptions) *TokenEntitlements {
	return &TokenEntitlements{c: e.c, token: newFromToken(p, opts)}
}

// TokenEntitlements decides entitlements for one verified principal.
type TokenEntitlements struct {
	c     *Client
	token fromToken
}

// Attribution is who the principal's checks and consumes name.
func (t *TokenEntitlements) Attribution() Attribution { return t.token.attribution }

// Customer is the cus_… id of the Customer the principal's checks and
// consumes are decided for, or ErrCustomerUnresolved.
func (t *TokenEntitlements) Customer(ctx context.Context) (string, error) {
	return t.token.customer(ctx, t.c)
}

// CheckRequest asks whether a feature may be used.
type CheckRequest struct {
	// Feature is the feature's key. Required.
	Feature string
	// Quantity is how much would be used, a decimal such as "12" or "0.5";
	// 1 when empty.
	Quantity string
}

// ConsumeRequest uses a metered feature, recording its usage event when it
// is allowed.
type ConsumeRequest struct {
	// Feature is the feature's key. Required.
	Feature string
	// Quantity is how much is used, a decimal such as "12" or "0.5"; 1 when
	// empty, and 1 on a count meter.
	Quantity string
	// TransactionID is the usage event's transaction id, fixed when the usage
	// happens: a consume repeated with it answers the first decision
	// (Replayed) and consumes nothing again. Required.
	TransactionID string
	// EventType is the usage event's type; required when the feature's meter
	// has several.
	EventType string
	// Properties are the usage event's properties.
	Properties map[string]any
}

// Check asks whether the principal's Customer may use the feature, naming
// who would use. A denial is Allowed false with a Reason, not an error; on
// actor_limit_reached the answer's ActorLimitReached method is the actor
// limit that refused, and otherwise MeteredLimit is the feature's. The
// answer's Warnings list attribution the API dropped (invalid_actor).
// Nothing is consumed. Like Consume, it names the token's organization as
// its subject, which billing resolves to its Customer in the same call, so
// nothing is looked up first. It answers ErrCustomerUnresolved when no
// Customer pays: at once, asking nothing, for a token outside any
// organization with no CustomerID; after asking, for an organization with
// no Customer.
func (t *TokenEntitlements) Check(ctx context.Context, req CheckRequest) (*management.CheckEntitlementResponse, error) {
	if req.Feature == "" {
		return nil, fmt.Errorf("%w: Feature is required", ErrInvalidRequest)
	}
	customerID, subject, err := t.token.payer()
	if err != nil {
		return nil, err
	}
	a := t.token.attribution
	body := &management.CheckEntitlementRequest{
		CustomerID:         customerID,
		Subject:            subject,
		Feature:            management.Ptr(req.Feature),
		Quantity:           optional(req.Quantity),
		Actor:              a.Actor.input(),
		OnBehalfOf:         a.OnBehalfOf.input(),
		ThirdPartyClientID: optional(a.ThirdPartyClientID),
		Via:                a.Via.input(),
	}
	var res *management.CheckEntitlementResponse
	err = t.c.retry(ctx, func() error {
		var err error
		res, err = t.c.api.Billing.Entitlements.Check(ctx, body, management.WithMaxRetries(0))
		return err
	})
	if err != nil {
		return nil, t.token.unresolved(err)
	}
	return res, nil
}

// Consume uses the feature for the principal's Customer and, when allowed,
// records the usage event, attributed to who used. A denial is Allowed false
// with a Reason, not an error; on actor_limit_reached the answer's
// ActorLimitReached method is the actor limit that refused. The answer's
// Warnings list attribution the API dropped (invalid_actor) and how the
// event does not fit its event type. A 429 consume_busy is retried after its
// Retry-After with the same transaction id, as a 5xx is; one still busy
// after the retries matches management.ErrConsumeBusy.
//
// Without a CustomerID it names the token's organization as its subject
// (pontive-spec 56 §5.7): billing finds the organization's Customer inside
// the consume, so a consume is one call, with no lookup before it. It
// answers ErrCustomerUnresolved, and consumes nothing, when no Customer
// pays: at once, asking nothing, for a token outside any organization;
// after asking, for an organization with no Customer.
func (t *TokenEntitlements) Consume(ctx context.Context, req ConsumeRequest) (*management.ConsumeEntitlementResponse, error) {
	if req.Feature == "" {
		return nil, fmt.Errorf("%w: Feature is required", ErrInvalidRequest)
	}
	if err := checkTransactionID(req.TransactionID); err != nil {
		return nil, err
	}
	properties, err := encodeProperties(req.Properties)
	if err != nil {
		return nil, err
	}
	customerID, subject, err := t.token.payer()
	if err != nil {
		return nil, err
	}
	a := t.token.attribution
	body := &management.ConsumeEntitlementRequest{
		CustomerID:         customerID,
		Subject:            subject,
		Feature:            management.Ptr(req.Feature),
		Quantity:           optional(req.Quantity),
		TransactionID:      management.Ptr(req.TransactionID),
		EventType:          optional(req.EventType),
		Actor:              a.Actor.input(),
		OnBehalfOf:         a.OnBehalfOf.input(),
		ThirdPartyClientID: optional(a.ThirdPartyClientID),
		Via:                a.Via.input(),
	}
	if properties != nil {
		body.Properties = properties
	}
	var res *management.ConsumeEntitlementResponse
	err = t.c.retry(ctx, func() error {
		var err error
		res, err = t.c.api.Billing.Entitlements.Consume(ctx, body, management.WithMaxRetries(0))
		return err
	})
	if err != nil {
		return nil, t.token.unresolved(err)
	}
	return res, nil
}
