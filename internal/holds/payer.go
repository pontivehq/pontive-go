package holds

import (
	"context"
	"errors"
	"net/http"

	"github.com/pontivehq/pontive-go/management"
)

// codeHoldNotFound is a release by transaction id that found no hold.
const codeHoldNotFound = "hold_not_found"

// codeHoldClosed is a release of a hold already settled or expired.
const codeHoldClosed = "hold_closed"

// Payer is who pays: the caller's Customer, or the token's organization's,
// which billing resolves inside the call (pontive-spec 56 §5.7).
type Payer struct {
	CustomerID string
	OrgID      string
}

// Key names the payer in this process's memory.
func (p Payer) Key() string {
	if p.CustomerID != "" {
		return "customer:" + p.CustomerID
	}
	return "organization:" + p.OrgID
}

// Known reports whether billing can resolve the payer: a Customer, or an
// organization.
func (p Payer) Known() bool { return p.CustomerID != "" || p.OrgID != "" }

// Names is the payer as billing's requests name it: the customer_id, else
// the organization as the subject.
func (p Payer) Names() (*string, *management.EntitlementSubjectInput) {
	if p.CustomerID != "" {
		return management.Ptr(p.CustomerID), nil
	}
	return nil, &management.EntitlementSubjectInput{Type: management.Ptr("organization"), ID: management.Ptr(p.OrgID)}
}

// Consume is a consume naming the payer.
func (p Payer) Consume(transactionID string) *management.ConsumeEntitlementRequest {
	body := &management.ConsumeEntitlementRequest{TransactionID: management.Ptr(transactionID)}
	body.CustomerID, body.Subject = p.Names()
	return body
}

// Hold is a hold naming the payer.
func (p Payer) Hold(transactionID string) *management.CreateHoldRequest {
	body := &management.CreateHoldRequest{TransactionID: management.Ptr(transactionID)}
	body.CustomerID, body.Subject = p.Names()
	return body
}

// Release is a release by transaction id naming the payer.
func (p Payer) Release(transactionID string) *management.ReleaseHoldByTransactionRequest {
	body := &management.ReleaseHoldByTransactionRequest{TransactionID: management.Ptr(transactionID)}
	body.CustomerID, body.Subject = p.Names()
	return body
}

// Attribution is who used, as billing's requests take it.
type Attribution struct {
	Actor              *management.ActorInput
	OnBehalfOf         *management.ActorRefInput
	ThirdPartyClientID *string
	Via                *management.ActorRefInput
}

// OnHold fills a hold's attribution.
func (a Attribution) OnHold(body *management.CreateHoldRequest) {
	body.Actor, body.OnBehalfOf, body.ThirdPartyClientID, body.Via = a.Actor, a.OnBehalfOf, a.ThirdPartyClientID, a.Via
}

// OnConsume fills a consume's attribution.
func (a Attribution) OnConsume(body *management.ConsumeEntitlementRequest) {
	body.Actor, body.OnBehalfOf, body.ThirdPartyClientID, body.Via = a.Actor, a.OnBehalfOf, a.ThirdPartyClientID, a.Via
}

// Settle settles a hold by its id.
func Settle(ctx context.Context, api *management.Client, holdID string, body *management.SettleHoldRequest) error {
	_, err := api.Billing.Entitlements.Holds.Settle(ctx, holdID, body, management.WithMaxRetries(0))
	return err
}

// Release releases a hold by its id.
func Release(ctx context.Context, api *management.Client, holdID string) error {
	_, err := api.Billing.Entitlements.Holds.Release(ctx, holdID, management.WithMaxRetries(0))
	return err
}

// ReleaseByTransaction releases a transaction's hold; hold_not_found is
// nothing to release.
func ReleaseByTransaction(ctx context.Context, api *management.Client, body *management.ReleaseHoldByTransactionRequest) error {
	_, err := api.Billing.Entitlements.Holds.ReleaseByTransaction(ctx, body, management.WithMaxRetries(0))
	var apiErr *management.APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound && apiErr.Code == codeHoldNotFound {
		return nil
	}
	return err
}
