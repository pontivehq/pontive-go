package decisions

import (
	"errors"
	"net/http"
	"strconv"
	"sync"

	"github.com/pontivehq/pontive-go/management"
)

// The values of a feature's on_unavailable (pontive-spec 39, Latency,
// freshness and failure).
const (
	onUnavailableAllow = "allow"
	onUnavailableDeny  = "deny"
)

// maxRemembered bounds each of the memory's maps.
const maxRemembered = 10_000

// memory is what this process last saw of each Customer's features while
// billing answered (the build plan's U2): each feature's on_unavailable,
// from the entitlement halves' answers, and the Customer's id, when an
// answer named it. A feature never seen is refused while billing does not
// answer.
type memory struct {
	mu            sync.Mutex
	onUnavailable map[string]string // payer key, NUL, feature → allow or deny
	customers     map[string]string // payer key → cus_…
}

func newMemory() *memory {
	return &memory{onUnavailable: map[string]string{}, customers: map[string]string{}}
}

// learn keeps what an answered decision says of the payer's features.
func (m *memory) learn(payer payer, d *management.Decision, features ...string) {
	seen := map[string]*string{}
	switch {
	case d.EntitlementConsumption() != nil:
		seen[features[0]] = d.EntitlementConsumption().OnUnavailable
	case d.EntitlementCheck() != nil:
		seen[features[0]] = d.EntitlementCheck().OnUnavailable
	case d.EntitlementHold() != nil:
		byFeature := d.EntitlementHold().OnUnavailable
		for _, f := range features {
			if v, ok := byFeature[f]; ok {
				seen[f] = &v
			} else {
				seen[f] = nil
			}
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for f, v := range seen {
		key := payer.key() + "\x00" + f
		if v == nil || (*v != onUnavailableAllow && *v != onUnavailableDeny) {
			// billing names none: as never seen.
			delete(m.onUnavailable, key)
			continue
		}
		remember(m.onUnavailable, key, *v)
	}
	if d.CustomerID != nil && *d.CustomerID != "" && payer.customerID == "" {
		remember(m.customers, payer.key(), *d.CustomerID)
	}
}

// of is the feature's on_unavailable as last seen for the payer: allow,
// deny, or "" when never seen.
func (m *memory) of(payer payer, feature string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.onUnavailable[payer.key()+"\x00"+feature]
}

// customer is the payer's Customer id: the caller's, or the one an answer
// named for the organization; "" when neither is known, and the billing
// client looks it up.
func (m *memory) customer(payer payer) string {
	if payer.customerID != "" {
		return payer.customerID
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.customers[payer.key()]
}

// remember sets key, making room by forgetting any one entry when full.
func remember(into map[string]string, key, value string) {
	if _, ok := into[key]; !ok && len(into) >= maxRemembered {
		for k := range into {
			delete(into, k)
			break
		}
	}
	into[key] = value
}

// unavailable reads a decision's error. When it is billing not answering
// after authorization did (503 entitlement_unavailable), handled is true:
// with the decision to go ahead with when every feature's on_unavailable
// is allow, as last seen for the payer; with the *UnavailableError
// refusing it otherwise (pontive-spec 56 §5.8). Any other error is not
// handled.
func (c *Client) unavailable(err error, payer payer, transactionID string, features []string) (d *management.Decision, refused error, handled bool) {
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
	for _, f := range features {
		if v := c.memory.of(payer, f); v != onUnavailableAllow {
			return nil, &UnavailableError{Half: HalfEntitlement, Feature: f, OnUnavailable: v, Authorization: auth, Err: err}, true
		}
	}
	d = &management.Decision{Object: "decision", Allowed: true, TransactionID: transactionID, Authorization: auth}
	if id := c.memory.customer(payer); id != "" {
		d.CustomerID = management.Ptr(id)
	}
	return d, nil, true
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
