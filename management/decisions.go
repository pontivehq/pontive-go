package management

import (
	"bytes"
	"encoding/json"
)

// The objects a decision's entitlement half answers with (pontive-spec 56
// §5.2): the entitlement routes' own.
const (
	// ObjectEntitlementConsumption is a consume's answer: a consume-mode
	// decision that reached the consume.
	ObjectEntitlementConsumption = "entitlement_consumption"
	// ObjectEntitlementHold is a hold's answer: any hold-mode decision whose
	// entitlement half ran, a gated one's dry run included.
	ObjectEntitlementHold = "entitlement_hold"
	// ObjectEntitlementCheck is the entitlement check's answer: a gated
	// consume-mode decision the check or the approval stopped.
	ObjectEntitlementCheck = "entitlement_check"
)

// What a decision was refused by: a [Decision]'s RefusedBy.
const (
	RefusedByAuthorization = "authorization"
	RefusedByApproval      = "approval"
	RefusedByEntitlement   = "entitlement"
)

// The reasons a decision is refused by authorization (pontive-spec 56 §5.3),
// beside an approval's and an entitlement's.
const (
	// ReasonNotPermitted: the principal does not hold the permission on the
	// object. For a delegated principal, the authorization half's
	// RefusedSide says which side refused: subject, actor or both.
	ReasonNotPermitted = "not_permitted"
	// ReasonDelegationInactive: a delegated token whose delegation is no
	// longer live.
	ReasonDelegationInactive = "delegation_inactive"
	// ReasonOutsideOrganization: a delegated token bounded to its
	// organization, asked about an object outside it.
	ReasonOutsideOrganization = "outside_organization"
)

// The modes of a decision, a [DecisionRequest]'s Mode.
const (
	// ModeConsume consumes a known quantity, the default.
	ModeConsume = "consume"
	// ModeHold holds a call's worst case before it runs, settled after.
	ModeHold = "hold"
)

// EntitlementObject is the object of the decision's entitlement half:
// ObjectEntitlementConsumption, ObjectEntitlementHold or
// ObjectEntitlementCheck, or "" when the half did not run.
func (d *Decision) EntitlementObject() string {
	if d == nil || isNull(d.Entitlement) {
		return ""
	}
	var head struct {
		Object string `json:"object"`
	}
	if json.Unmarshal(d.Entitlement, &head) != nil {
		return ""
	}
	return head.Object
}

// EntitlementConsumption is the consume's answer, in consume mode: Allowed,
// Reason and Limit (its ActorLimitReached and MeteredLimit), EventID,
// Replayed, OnUnavailable and Warnings. It is nil when the entitlement half
// answered something else, or did not run.
func (d *Decision) EntitlementConsumption() *ConsumeEntitlementResponse {
	return entitlementAs[ConsumeEntitlementResponse](d, ObjectEntitlementConsumption)
}

// EntitlementHold is the hold's answer, in hold mode: Allowed, Reason, the
// refusing line's Feature and Limit, the Hold (nil on a refusal and on a
// gated call's dry run), NearLimit, Replayed, OnUnavailable by feature and
// Warnings. It is nil when the entitlement half answered something else, or
// did not run.
func (d *Decision) EntitlementHold() *CreateHoldResponse {
	return entitlementAs[CreateHoldResponse](d, ObjectEntitlementHold)
}

// EntitlementCheck is the entitlement check's answer, on a gated
// consume-mode call the check or the approval stopped. It is nil when the
// entitlement half answered something else, or did not run.
func (d *Decision) EntitlementCheck() *CheckEntitlementResponse {
	return entitlementAs[CheckEntitlementResponse](d, ObjectEntitlementCheck)
}

func entitlementAs[T any](d *Decision, object string) *T {
	if d.EntitlementObject() != object {
		return nil
	}
	var v T
	if json.Unmarshal(d.Entitlement, &v) != nil {
		return nil
	}
	return &v
}

// ActorLimitReached is the actor limit that refused the hold, on Reason
// actor_limit_reached, as [CheckEntitlementResponse.ActorLimitReached] is a
// check's; nil for any other answer.
func (r *CreateHoldResponse) ActorLimitReached() *ActorLimitReached {
	if r == nil {
		return nil
	}
	return actorLimitReached(r.Reason, r.Limit)
}

// MeteredLimit is the refusing line's metered limit as the hold read it, as
// [CheckEntitlementResponse.MeteredLimit] is a check's.
func (r *CreateHoldResponse) MeteredLimit() *MeteredEntitlement {
	if r == nil {
		return nil
	}
	return meteredLimit(r.Reason, r.Limit)
}

func isNull(raw json.RawMessage) bool {
	b := bytes.TrimSpace(raw)
	return len(b) == 0 || bytes.Equal(b, []byte("null"))
}
