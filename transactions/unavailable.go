package transactions

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/pontivehq/pontive-go/internal/holds"
	"github.com/pontivehq/pontive-go/management"
)

// learn keeps what an answered decision says of the payer's features, in
// the memory of each feature's on_unavailable (the build plan's U2).
func (c *Client) learn(payer holds.Payer, d *management.Decision, features ...string) {
	switch {
	case d.EntitlementConsumption() != nil:
		c.memory.Learn(payer, map[string]*string{features[0]: d.EntitlementConsumption().OnUnavailable})
	case d.EntitlementCheck() != nil:
		c.memory.Learn(payer, map[string]*string{features[0]: d.EntitlementCheck().OnUnavailable})
	case d.EntitlementHold() != nil:
		c.memory.LearnHold(payer, d.EntitlementHold(), features)
	}
}

// unavailable reads a decision's error. When it is billing not answering
// after authorization did (503 entitlement_unavailable), handled is true:
// with the decision to go ahead with when every feature's on_unavailable
// is allow, as last seen for the payer; with the *UnavailableError
// refusing it otherwise (pontive-spec 56 §5.8). Any other error is not
// handled.
func (c *Client) unavailable(err error, payer holds.Payer, transactionID string, features []string) (d *management.Decision, refused error, handled bool) {
	var apiErr *management.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusServiceUnavailable || apiErr.Code != codeEntitlementUnavailable {
		return nil, nil, false
	}
	auth := authorizationOf(apiErr.Details)
	if !auth.Allowed {
		// Gated, and billing did not answer the check before the approval:
		// the call cannot go ahead.
		return nil, &UnavailableError{Half: HalfEntitlement, Authorization: auth, Err: err}, true
	}
	if f, v, ok := c.memory.Refusing(payer, features); !ok {
		return nil, &UnavailableError{Half: HalfEntitlement, Feature: f, OnUnavailable: v, Authorization: auth, Err: err}, true
	}
	return &management.Decision{Object: "decision", Allowed: true, TransactionID: transactionID, Authorization: auth}, nil, true
}

// authorizationOf is the authorization half entitlement_unavailable's
// details carry: authorization.allowed, .reason, .refused_side and
// .approval_request, each as text.
func authorizationOf(details []management.ErrorDetail) *management.DecisionAuthorization {
	a := &management.DecisionAuthorization{}
	for _, d := range details {
		switch d.Field {
		case "authorization.allowed":
			a.Allowed, _ = strconv.ParseBool(d.Message)
		case "authorization.reason":
			a.Reason = management.Ptr(d.Message)
		case "authorization.refused_side":
			a.RefusedSide = management.Ptr(d.Message)
		case "authorization.approval_request":
			a.ApprovalRequest = &management.ApprovalRequestRef{ID: d.Message}
		}
	}
	return a
}
