package management

import (
	"encoding/json"
	"testing"
)

// A decision's entitlement half is one of three answers, or null: each
// accessor decodes it by its object, and answers nil for the others.
func TestDecisionEntitlementByObject(t *testing.T) {
	decode := func(entitlement string) *Decision {
		t.Helper()
		var d Decision
		if err := json.Unmarshal([]byte(`{"object":"decision","allowed":false,"entitlement":`+entitlement+`}`), &d); err != nil {
			t.Fatal(err)
		}
		return &d
	}

	consumed := decode(`{"object":"entitlement_consumption","allowed":true,"event_id":"usage_1","on_unavailable":"allow","replayed":true,"warnings":[]}`)
	if c := consumed.EntitlementConsumption(); consumed.EntitlementObject() != ObjectEntitlementConsumption || c == nil ||
		valueOr(c.EventID, "") != "usage_1" || !c.Replayed || valueOr(c.OnUnavailable, "") != "allow" {
		t.Fatalf("a consumption: %+v", c)
	}
	if consumed.EntitlementHold() != nil || consumed.EntitlementCheck() != nil {
		t.Fatal("a consumption decoded as another answer")
	}

	held := decode(`{"object":"entitlement_hold","allowed":false,"reason":"actor_limit_reached","feature":"llm_output_tokens","hold":null,
		"limit":{"actor_limit_id":"alim_1","source":"plan","allowance":"10","used":"9"},"near_limit":false,"replayed":false,"warnings":[],
		"on_unavailable":{"llm_output_tokens":"deny"}}`)
	h := held.EntitlementHold()
	if h == nil || h.Hold != nil || valueOr(h.Feature, "") != "llm_output_tokens" || h.OnUnavailable["llm_output_tokens"] != "deny" {
		t.Fatalf("a hold: %+v", h)
	}
	if l := h.ActorLimitReached(); l == nil || l.ActorLimitID != "alim_1" || h.MeteredLimit() != nil {
		t.Fatalf("the hold's actor limit: %+v", l)
	}
	if held.EntitlementConsumption() != nil {
		t.Fatal("a hold decoded as a consumption")
	}

	checked := decode(`{"object":"entitlement_check","allowed":true,"replayed":false,"warnings":[]}`)
	if checked.EntitlementCheck() == nil || checked.EntitlementConsumption() != nil {
		t.Fatal("a check")
	}

	for _, none := range []string{`null`, `"weird"`, `{"object":"something_else"}`} {
		d := decode(none)
		if d.EntitlementObject() != "" && none != `{"object":"something_else"}` {
			t.Fatalf("%s: object %q", none, d.EntitlementObject())
		}
		if d.EntitlementConsumption() != nil || d.EntitlementHold() != nil || d.EntitlementCheck() != nil {
			t.Fatalf("%s decoded as an answer", none)
		}
	}
	var missing *Decision
	if missing.EntitlementObject() != "" || missing.EntitlementHold() != nil {
		t.Fatal("a nil decision")
	}
}
