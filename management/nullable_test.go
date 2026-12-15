package management

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

// A PATCH tells a field left out from a null: the first keeps the value, the
// second clears it.
func TestNullableSendsNullOrLeavesTheFieldOut(t *testing.T) {
	for _, c := range []struct {
		body UpdateActorLimitRequest
		want string
	}{
		{UpdateActorLimitRequest{}, `{}`},
		{UpdateActorLimitRequest{WarnAt: Null[[]int64]()}, `{"warn_at":null}`},
		{UpdateActorLimitRequest{WarnAt: Value([]int64{})}, `{"warn_at":[]}`},
		{UpdateActorLimitRequest{WarnAt: Value([]int64{50, 80})}, `{"warn_at":[50,80]}`},
	} {
		f := newFakeAPI(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
			writeJSON(w, http.StatusOK, map[string]any{"id": "alim_1"})
		})
		client := newTestClient(t, f, Config{})
		if _, err := client.Billing.ActorLimits.Update(context.Background(), "alim_1", &c.body); err != nil {
			t.Fatal(err)
		}
		if got := f.Calls()[0].Body; got != c.want {
			t.Errorf("sent %s, want %s", got, c.want)
		}
	}
}

func TestNullableReadsNullApartFromAbsent(t *testing.T) {
	var absent, null, set UpdateAgentRequest
	for raw, into := range map[string]*UpdateAgentRequest{
		`{}`:                       &absent,
		`{"jwks_uri":null}`:        &null,
		`{"jwks_uri":"https://x"}`: &set,
	} {
		if err := json.Unmarshal([]byte(raw), into); err != nil {
			t.Fatal(err)
		}
	}
	if !absent.JWKSURI.IsZero() || absent.JWKSURI.IsNull() {
		t.Error("an absent field is not left out")
	}
	if null.JWKSURI.IsZero() || !null.JWKSURI.IsNull() {
		t.Error("a null field is not null")
	}
	if v, ok := set.JWKSURI.Get(); !ok || v != "https://x" || set.JWKSURI.IsNull() {
		t.Errorf("a set field reads %q %t", v, ok)
	}
	if got := null.JWKSURI.Or("fallback"); got != "fallback" {
		t.Errorf("Or on null = %q", got)
	}
	if _, ok := absent.JWKSURI.Get(); ok {
		t.Error("an absent field has a value")
	}
	var bad Nullable[int64]
	if err := json.Unmarshal([]byte(`"x"`), &bad); err == nil {
		t.Error("a value of another type is accepted")
	}
}

// An answer's nullable field is a pointer: null is nil.
func TestAnAnswersNullIsNil(t *testing.T) {
	var l ActorLimitReached
	if err := json.Unmarshal([]byte(`{"actor_limit_id":"alim_1","used":null}`), &l); err != nil {
		t.Fatal(err)
	}
	if l.Used != nil {
		t.Errorf("used = %q", *l.Used)
	}
	if err := json.Unmarshal([]byte(`{"used":"3"}`), &l); err != nil || l.Used == nil || *l.Used != "3" {
		t.Errorf("used = %v, %v", l.Used, err)
	}
}
