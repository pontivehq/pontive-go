package billing

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/pontivehq/pontive-go/internal/flight"
	"github.com/pontivehq/pontive-go/management"
)

// subjectOrganization is the lookup's subject type for an organization.
const subjectOrganization = "organization"

// codeCustomerNotFound is the lookup's answer for a subject with no Customer.
const codeCustomerNotFound = "customer_not_found"

// customers looks up and caches the Customer of each organization, through
// GET /v1/entitlements/customer on the authz host. One lookup per
// organization is in flight at a time; an organization without a Customer is
// never cached, so a Customer created after a customer_unresolved is found at
// once.
type customers struct {
	c   *Client
	ttl time.Duration

	mu      sync.Mutex
	cached  map[string]cachedCustomer
	lookups flight.Group[string, string]
}

type cachedCustomer struct {
	id    string
	until time.Time
}

func newCustomers(c *Client, ttl time.Duration) *customers {
	return &customers{c: c, ttl: ttl, cached: map[string]cachedCustomer{}}
}

// of is the cus_… id of the organization's Customer, or ErrCustomerUnresolved
// when it has none.
func (cs *customers) of(ctx context.Context, orgID string) (string, error) {
	cs.mu.Lock()
	e, ok := cs.cached[orgID]
	cs.mu.Unlock()
	if ok && time.Now().Before(e.until) {
		return e.id, nil
	}
	return cs.lookups.Do(ctx, orgID, func(ctx context.Context) (string, error) {
		var res *management.GetEntitlementCustomerResponse
		err := cs.c.retry(ctx, func() error {
			var err error
			res, err = cs.c.api.Billing.Entitlements.GetCustomer(ctx, &management.GetEntitlementCustomerParams{
				SubjectType: subjectOrganization,
				SubjectID:   orgID,
			}, management.WithMaxRetries(0))
			return err
		})
		var apiErr *management.APIError
		switch {
		case errors.As(err, &apiErr) && apiErr.Code == codeCustomerNotFound:
			return "", fmt.Errorf("%w: the organization %s has no Customer; create it, or pass TokenOptions.CustomerID: %w", ErrCustomerUnresolved, orgID, err)
		case err != nil:
			return "", fmt.Errorf("billing: looking up the Customer of the organization %s: %w", orgID, err)
		case res.CustomerID == "":
			return "", fmt.Errorf("billing: looking up the Customer of the organization %s: the answer names none", orgID)
		}
		cs.store(orgID, res.CustomerID)
		return res.CustomerID, nil
	})
}

func (cs *customers) store(orgID, customerID string) {
	now := time.Now()
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if len(cs.cached) >= maxCachedCustomers {
		for k, v := range cs.cached {
			if !now.Before(v.until) {
				delete(cs.cached, k)
			}
		}
		// Still full: make room by forgetting any one.
		for k := range cs.cached {
			if len(cs.cached) < maxCachedCustomers {
				break
			}
			delete(cs.cached, k)
		}
	}
	cs.cached[orgID] = cachedCustomer{id: customerID, until: now.Add(cs.ttl)}
}
