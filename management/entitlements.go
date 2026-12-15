package management

import (
	"bytes"
	"encoding/json"
)

// Why a check or consume was denied (pontive-spec 39, Check, list, consume):
// the Reason of a CheckEntitlementResponse, a ConsumeEntitlementResponse or a
// CheckMyEntitlementResponse whose Allowed is false. A denial is an answer,
// never an error.
const (
	ReasonNotEntitled        = "not_entitled"
	ReasonAllowanceExhausted = "allowance_exhausted"
	ReasonBalanceExhausted   = "balance_exhausted"
	ReasonAccessRestricted   = "access_restricted"
	ReasonBudgetReached      = "budget_reached"
	ReasonActorLimitReached  = "actor_limit_reached"
)

// ActorLimitReached is the actor limit that refused the check, on Reason
// actor_limit_reached: the first in the order plan, manual, customer, with
// Used its target's usage before the request. It is nil for any other
// answer, whose Limit is a metered feature's ([CheckEntitlementResponse.MeteredLimit]).
func (r *CheckEntitlementResponse) ActorLimitReached() *ActorLimitReached {
	if r == nil {
		return nil
	}
	return actorLimitReached(r.Reason, r.Limit)
}

// MeteredLimit is the metered feature's limit as the check read it:
// allowance, used, remaining and the period. It is nil for a boolean or
// numeric feature, and on Reason actor_limit_reached, whose Limit is the
// actor limit that refused ([CheckEntitlementResponse.ActorLimitReached]).
func (r *CheckEntitlementResponse) MeteredLimit() *MeteredEntitlement {
	if r == nil {
		return nil
	}
	return meteredLimit(r.Reason, r.Limit)
}

// ActorLimitReached is the actor limit that refused the consume, on Reason
// actor_limit_reached, as [CheckEntitlementResponse.ActorLimitReached] is a
// check's; nil for any other answer.
func (r *ConsumeEntitlementResponse) ActorLimitReached() *ActorLimitReached {
	if r == nil {
		return nil
	}
	return actorLimitReached(r.Reason, r.Limit)
}

// MeteredLimit is the metered feature's limit as the consume read it, as
// [CheckEntitlementResponse.MeteredLimit] is a check's.
func (r *ConsumeEntitlementResponse) MeteredLimit() *MeteredEntitlement {
	if r == nil {
		return nil
	}
	return meteredLimit(r.Reason, r.Limit)
}

// ActorLimitReached is the actor limit that refused the end user's check,
// on Reason actor_limit_reached, as [CheckEntitlementResponse.ActorLimitReached]
// is the client's; nil for any other answer.
func (r *CheckMyEntitlementResponse) ActorLimitReached() *ActorLimitReached {
	if r == nil {
		return nil
	}
	return actorLimitReached(r.Reason, r.Limit)
}

// MeteredLimit is the metered feature's limit as the end user's check read
// it, as [CheckEntitlementResponse.MeteredLimit] is the client's.
func (r *CheckMyEntitlementResponse) MeteredLimit() *MeteredEntitlement {
	if r == nil {
		return nil
	}
	return meteredLimit(r.Reason, r.Limit)
}

// reason is a decision's Reason, null when it is allowed.
func actorLimitReached(reason *string, limit json.RawMessage) *ActorLimitReached {
	if valueOr(reason, "") != ReasonActorLimitReached {
		return nil
	}
	return decodeLimit[ActorLimitReached](limit)
}

func meteredLimit(reason *string, limit json.RawMessage) *MeteredEntitlement {
	if valueOr(reason, "") == ReasonActorLimitReached {
		return nil
	}
	return decodeLimit[MeteredEntitlement](limit)
}

// decodeLimit decodes a decision's limit, nil when it is null or is not an
// object of T's shape.
func decodeLimit[T any](limit json.RawMessage) *T {
	if b := bytes.TrimSpace(limit); len(b) == 0 || b[0] != '{' {
		return nil
	}
	var v T
	if json.Unmarshal(limit, &v) != nil {
		return nil
	}
	return &v
}
