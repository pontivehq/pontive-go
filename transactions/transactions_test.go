package transactions

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pontivehq/pontive-go/approval"
	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourceserver"
)

func TestRequireAndConsumeAsksOnceAndAnswersTheDecision(t *testing.T) {
	f := newFakeAPI()
	c := newTestClient(t, f, nil)
	req := pay()
	req.Approval = &Approval{Summary: "Pay invoice INV-0042", Details: map[string]any{"invoice": "INV-0042", "amount": 2500}}
	d, err := c.RequireAndConsume(t.Context(), alice, req)
	if err != nil || !d.Allowed || d.Unavailable {
		t.Fatalf("RequireAndConsume: %+v, %v", d, err)
	}
	if res := d.EntitlementConsumption(); res == nil || deref(res.EventID) != "usage_1" || d.EntitlementHold() != nil {
		t.Fatalf("the entitlement half: %s", d.Entitlement)
	}
	if d.Principal == nil || d.Principal.Act == nil || d.Principal.Act.Sub != "agt_research" {
		t.Fatalf("the echoed principal: %+v", d.Principal)
	}

	calls := f.of(routeDecide)
	if len(calls) != 1 {
		t.Fatalf("%d decisions asked, want 1", len(calls))
	}
	body := calls[0].decoded(t)
	digest, _ := approval.Digest(req.Approval.Details)
	want := map[string]any{
		"token": "the-token", "audience": "https://mcp.acme.com/mcp", "permission": "invoice_pay", "resource": map[string]any{"type": "invoice", "id": "res_inv42"},
		"mode": "consume", "feature": "ai_credits", "quantity": "12", "transaction_id": "txn_1", "call_digest": payDigest,
		"event_type": "tool_call", "properties": map[string]any{"tool": "pay_invoice"},
		"approval": map[string]any{"summary": "Pay invoice INV-0042", "details_digest": digest},
	}
	if !reflect.DeepEqual(body, want) {
		t.Fatalf("the decision sent\n%v\nwant\n%v", body, want)
	}
}

func TestRequireAndConsumeNamesTheCustomerAndExplains(t *testing.T) {
	f := newFakeAPI()
	c := newTestClient(t, f, nil)
	req := pay()
	req.CustomerID, req.Explain = "cus_globex", true
	if _, err := c.RequireAndConsume(t.Context(), alice, req); err != nil {
		t.Fatal(err)
	}
	body := f.of(routeDecide)[0].decoded(t)
	if body["customer_id"] != "cus_globex" || body["explain"] != true {
		t.Fatalf("the decision sent %v", body)
	}
	for _, k := range []string{"actor", "on_behalf_of", "third_party_client_id", "via"} {
		if _, ok := body[k]; ok {
			t.Fatalf("a decision attributes from the token alone, but sent %s", k)
		}
	}
}

// pontive-spec 56 D7: scopes are tested first, and a token without one asks
// nothing, so no approval is spent on a call its scopes refuse.
func TestScopesAreTestedBeforeAnythingIsAsked(t *testing.T) {
	f := newFakeAPI()
	c := newTestClient(t, f, nil)
	req := pay()
	req.Scopes = []string{"invoices:pay", "invoices:write"}
	_, err := c.RequireAndConsume(t.Context(), alice, req)
	var be *resourceserver.BearerError
	if !errors.As(err, &be) || !errors.Is(err, resourceserver.ErrInsufficientScope) || be.Status != http.StatusForbidden ||
		!strings.Contains(be.WWWAuthenticate, `scope="invoices:pay invoices:write"`) {
		t.Fatalf("a missing scope: %v", err)
	}
	hold := generate()
	hold.Scopes = []string{"reports:write"}
	if _, err := c.RequireAndHold(t.Context(), alice, hold); !errors.Is(err, resourceserver.ErrInsufficientScope) {
		t.Fatalf("a hold without the scope: %v", err)
	}
	if n := len(f.of(routeDecide)); n != 0 {
		t.Fatalf("%d decisions asked for a token without the scope", n)
	}
}

func TestRequestsTheAPIWouldRefuseAreNotSent(t *testing.T) {
	f := newFakeAPI()
	c := newTestClient(t, f, nil)
	for name, edit := range map[string]func(*ConsumeRequest){
		"no permission":       func(r *ConsumeRequest) { r.Permission = "" },
		"no resource id":      func(r *ConsumeRequest) { r.Resource.ID = "" },
		"no feature":          func(r *ConsumeRequest) { r.Feature = "" },
		"no transaction id":   func(r *ConsumeRequest) { r.TransactionID = "" },
		"a long transaction":  func(r *ConsumeRequest) { r.TransactionID = strings.Repeat("x", 129) },
		"a control character": func(r *ConsumeRequest) { r.TransactionID = "txn\n1" },
		"undigestible":        func(r *ConsumeRequest) { r.Approval = &Approval{Details: func() {}} },
	} {
		req := pay()
		edit(&req)
		if _, err := c.RequireAndConsume(t.Context(), alice, req); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := c.RequireAndConsume(t.Context(), &resourceserver.Principal{Sub: "user_alice"}, pay()); !errors.Is(err, ErrInvalidRequest) {
		t.Errorf("a principal without its token: %v", err)
	}
	for name, edit := range map[string]func(*HoldRequest){
		"no lines":          func(r *HoldRequest) { r.Lines = nil },
		"eleven lines":      func(r *HoldRequest) { r.Lines = make([]Line, 11) },
		"a line unpriced":   func(r *HoldRequest) { r.Lines[0].Quantity = "" },
		"a short TTL":       func(r *HoldRequest) { r.TTL = 29 * time.Second },
		"a long TTL":        func(r *HoldRequest) { r.TTL = time.Hour + time.Second },
		"a fractional TTL":  func(r *HoldRequest) { r.TTL = 90*time.Second + time.Millisecond },
		"no transaction id": func(r *HoldRequest) { r.TransactionID = "" },
	} {
		req := generate()
		edit(&req)
		if _, err := c.RequireAndHold(t.Context(), alice, req); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := len(f.calls); n != 0 {
		t.Fatalf("%d calls for refused requests", n)
	}
}

func TestARefusalByAuthorizationIsAnError(t *testing.T) {
	f := newFakeAPI()
	f.then(routeDecide, decision(map[string]any{
		"refused_by": "authorization", "reason": "not_permitted",
		"authorization": map[string]any{"allowed": false, "reason": "not_permitted", "refused_side": "actor"},
	}))
	c := newTestClient(t, f, nil)
	_, err := c.RequireAndConsume(t.Context(), alice, pay())
	var refused *AuthorizationRefusedError
	if !errors.As(err, &refused) || refused.Reason != management.ReasonNotPermitted || refused.RefusedSide != "actor" ||
		refused.Decision == nil || deref(refused.Decision.RefusedBy) != "authorization" {
		t.Fatalf("RequireAndConsume: %#v", err)
	}
	w := httptest.NewRecorder()
	WriteError(w, err)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"insufficient_permission"`) {
		t.Fatalf("WriteError: %d %s", w.Code, w.Body)
	}
}

func TestAnApprovalRefusalIsTheApprovalPackagesError(t *testing.T) {
	f := newFakeAPI()
	f.then(routeDecide, decision(map[string]any{
		"refused_by": "approval", "reason": "approval_required",
		"authorization": map[string]any{"allowed": false, "reason": "approval_required", "retry_after": 5, "approval_request": map[string]any{
			"id": "apr_1", "status": "pending", "url": "https://acme.auth.us.pontive.app/approve?approval_request=apr_1", "expires_at": "2026-12-16T10:10:00Z", "retry_after": 5,
		}},
	}))
	c := newTestClient(t, f, nil)
	_, err := c.RequireAndConsume(t.Context(), alice, pay())
	var ae *ApprovalRequiredError
	var re *approval.RequiredError
	if !errors.As(err, &ae) || !errors.As(err, &re) || !errors.Is(err, approval.ErrRequired) || errors.Is(err, approval.ErrDenied) {
		t.Fatalf("RequireAndConsume: %#v", err)
	}
	if ae.RequestID() != "apr_1" || !strings.HasSuffix(ae.URL(), "apr_1") || ae.RetryAfter != 5*time.Second || ae.Action != "invoice_pay" || ae.ResourceID != "res_inv42" || ae.Decision == nil {
		t.Fatalf("the approval error: %+v", ae)
	}
	w := httptest.NewRecorder()
	WriteError(w, err)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"approval_url"`) || w.Header().Get("Retry-After") != "5" {
		t.Fatalf("WriteError: %d %v %s", w.Code, w.Header(), w.Body)
	}
}

func TestAnEntitlementRefusalNamesItsLimitNeverTheExplanation(t *testing.T) {
	f := newFakeAPI()
	f.then(routeDecide, decision(map[string]any{
		"refused_by": "entitlement", "reason": "actor_limit_reached", "customer_id": "cus_acme",
		"entitlement": map[string]any{
			"object": "entitlement_consumption", "allowed": false, "reason": "actor_limit_reached", "on_unavailable": "deny", "replayed": false, "warnings": []any{},
			"limit": map[string]any{
				"actor_limit_id": "alim_1", "source": "customer", "allowance": "500", "used": "496",
				"target": map[string]any{"type": "actor", "actor_type": "agent", "actor_id": "agt_research"}, "measure": map[string]any{"feature": "ai_credits"},
			},
		},
		"explanation": map[string]any{"authorization": map[string]any{"steps": []any{map[string]any{"step": "role", "result": "allowed", "secret": "role_admin"}}}},
	}))
	c := newTestClient(t, f, nil)
	_, err := c.RequireAndConsume(t.Context(), alice, pay())
	var ent *EntitlementRefusedError
	if !errors.As(err, &ent) || ent.Reason != management.ReasonActorLimitReached || ent.Feature != "ai_credits" {
		t.Fatalf("RequireAndConsume: %#v", err)
	}
	l := ent.ActorLimitReached()
	if l == nil || l.ActorLimitID != "alim_1" || deref(l.Used) != "496" || ent.MeteredLimit() != nil {
		t.Fatalf("the actor limit: %+v", l)
	}
	if ent.Decision.Explanation == nil {
		t.Fatal("the decision kept for the server's logs lost its explanation")
	}
	w := httptest.NewRecorder()
	WriteError(w, err)
	body := w.Body.String()
	if w.Code != http.StatusPaymentRequired || !strings.Contains(body, `"code":"actor_limit_reached"`) || !strings.Contains(body, `"alim_1"`) {
		t.Fatalf("WriteError: %d %s", w.Code, body)
	}
	for _, text := range []string{body, ent.Error(), ent.ToolResultText("pay_invoice"), ToolResultText("pay_invoice", err)} {
		if strings.Contains(text, "role_admin") || strings.Contains(text, "explanation") {
			t.Fatalf("the explanation reached the caller: %s", text)
		}
	}
	if got := ent.ToolResultText("pay_invoice"); got != `The tool "pay_invoice" was not run: limit reached for this agent (496 of 500 ai_credits).` {
		t.Fatalf("ToolResultText: %s", got)
	}
}

// pontive-spec 56 §6.1: consume_busy is retried after its Retry-After, up to
// the call's deadline, with the same transaction id.
func TestConsumeBusyIsRetriedAfterRetryAfterUntilTheDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI()
		busy := apiError(http.StatusTooManyRequests, "consume_busy", "2")
		f.then(routeDecide, busy, busy)
		c := newTestClient(t, f, nil)
		start := time.Now()
		d, err := c.RequireAndConsume(t.Context(), alice, pay())
		if err != nil || !d.Allowed {
			t.Fatalf("RequireAndConsume: %v", err)
		}
		if waited := time.Since(start); waited != 4*time.Second {
			t.Fatalf("waited %v, want two Retry-Afters of 2s", waited)
		}
		calls := f.of(routeDecide)
		if len(calls) != 3 || string(calls[0].body) != string(calls[2].body) {
			t.Fatalf("%d attempts, or the retry changed the decision", len(calls))
		}

		// A deadline the next wait would pass ends the retries.
		f.then(routeDecide, busy, busy)
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		_, err = c.RequireAndConsume(ctx, alice, pay())
		var apiErr *management.APIError
		if !errors.Is(err, management.ErrConsumeBusy) || !errors.As(err, &apiErr) {
			t.Fatalf("busy past the deadline: %v", err)
		}
		if n := len(f.of(routeDecide)); n != 5 {
			t.Fatalf("%d attempts in all, want 5", n)
		}
		w := httptest.NewRecorder()
		WriteError(w, err)
		if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "2" {
			t.Fatalf("WriteError: %d %v", w.Code, w.Header())
		}

		// hold_limit_reached is a limit, never retried.
		f.then(routeDecide, apiError(http.StatusTooManyRequests, "hold_limit_reached", ""))
		if _, err := c.RequireAndHold(t.Context(), alice, generate()); !errors.Is(err, management.ErrRateLimited) || len(f.of(routeDecide)) != 6 {
			t.Fatalf("hold_limit_reached: %v", err)
		}
	})
}

func TestNoCustomerAndNoAuthorizationAreErrors(t *testing.T) {
	f := newFakeAPI()
	f.then(routeDecide,
		apiError(http.StatusUnprocessableEntity, "customer_unresolved", ""),
		apiError(http.StatusServiceUnavailable, "authorization_unavailable", ""),
		apiError(http.StatusBadRequest, "invalid_token", ""),
	)
	c := newTestClient(t, f, nil)
	_, err := c.RequireAndConsume(t.Context(), alice, pay())
	if !errors.Is(err, ErrCustomerUnresolved) {
		t.Fatalf("customer_unresolved: %v", err)
	}
	w := httptest.NewRecorder()
	WriteError(w, err)
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), `"code":"customer_unresolved"`) {
		t.Fatalf("WriteError: %d %s", w.Code, w.Body)
	}

	_, err = c.RequireAndConsume(t.Context(), alice, pay())
	var ue *UnavailableError
	if !errors.As(err, &ue) || !errors.Is(err, ErrAuthorizationUnavailable) || errors.Is(err, ErrEntitlementUnavailable) {
		t.Fatalf("authorization_unavailable: %v", err)
	}
	w = httptest.NewRecorder()
	WriteError(w, err)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "authorization_unavailable") {
		t.Fatalf("WriteError: %d %s", w.Code, w.Body)
	}

	_, err = c.RequireAndConsume(t.Context(), alice, pay())
	w = httptest.NewRecorder()
	WriteError(w, err)
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "invalid_token") {
		t.Fatalf("invalid_token: %d %s", w.Code, w.Body)
	}
}

// entitlementUnavailable is the route's 503 after authorization allowed.
var entitlementUnavailable = apiError(http.StatusServiceUnavailable, "entitlement_unavailable", "",
	map[string]string{"field": "authorization.allowed", "message": "true"})

// The build plan's U2: the last on_unavailable seen per Customer and feature
// decides a call billing does not answer; a feature never seen is refused.
func TestOnUnavailableIsTheLastSeenPerCustomerAndFeature(t *testing.T) {
	f := newFakeAPI()
	f.then(routeDecide, entitlementUnavailable) // nothing seen yet
	seen := &errorsSeen{}
	c := newTestClient(t, f, seen)

	_, err := c.RequireAndConsume(t.Context(), alice, pay())
	var ue *UnavailableError
	if !errors.As(err, &ue) || !errors.Is(err, ErrEntitlementUnavailable) || ue.Feature != "ai_credits" || ue.OnUnavailable != "" || ue.Authorization == nil || !ue.Authorization.Allowed {
		t.Fatalf("a feature never seen: %#v", err)
	}

	// An answer names on_unavailable allow; then billing stops answering.
	if _, err := c.RequireAndConsume(t.Context(), alice, pay()); err != nil {
		t.Fatal(err)
	}
	f.then(routeDecide, entitlementUnavailable)
	d, err := c.RequireAndConsume(t.Context(), alice, pay())
	if err != nil || !d.Allowed || !d.Unavailable || d.TransactionID != "txn_1" || d.Entitlement != nil {
		t.Fatalf("on_unavailable allow: %+v, %v", d, err)
	}
	if err := c.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	consumes := f.of(routeConsume)
	if len(consumes) != 1 {
		t.Fatalf("%d consumes sent once billing answered, want 1", len(consumes))
	}
	want := map[string]any{
		"subject": map[string]any{"type": "organization", "id": "org_acme"}, "feature": "ai_credits", "quantity": "12", "transaction_id": "txn_1",
		"event_type": "tool_call", "properties": map[string]any{"tool": "pay_invoice"},
		"actor": map[string]any{"type": "agent", "id": "agt_research", "instance": "pod-7f3"}, "on_behalf_of": map[string]any{"type": "user", "id": "user_alice"},
		"record_only": true, "call_digest": payDigest,
	}
	if got := consumes[0].decoded(t); !reflect.DeepEqual(got, want) {
		t.Fatalf("the record-only consume sent once billing answered\n%v\nwant\n%v", got, want)
	}

	// Another Customer's feature was never seen.
	f.then(routeDecide, entitlementUnavailable)
	other := *alice
	other.OrgID = "org_globex"
	if _, err := c.RequireAndConsume(t.Context(), &other, pay()); !errors.Is(err, ErrEntitlementUnavailable) {
		t.Fatalf("another Customer: %v", err)
	}

	// deny, once seen, refuses.
	f.then(routeDecide, decision(map[string]any{"allowed": true, "authorization": map[string]any{"allowed": true}, "entitlement": map[string]any{
		"object": "entitlement_consumption", "allowed": true, "event_id": "usage_2", "on_unavailable": "deny", "replayed": false, "warnings": []any{},
	}}), entitlementUnavailable)
	if _, err := c.RequireAndConsume(t.Context(), alice, pay()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.RequireAndConsume(t.Context(), alice, pay()); !errors.As(err, &ue) || ue.OnUnavailable != "deny" {
		t.Fatalf("deny: %v", err)
	}

	// Gated, billing not answering the check before the approval: refused,
	// whatever the feature says.
	f.then(routeDecide, decision(map[string]any{"allowed": true}), apiError(http.StatusServiceUnavailable, "entitlement_unavailable", "",
		map[string]string{"field": "authorization.allowed", "message": "false"},
		map[string]string{"field": "authorization.reason", "message": "approval_required"},
	))
	if _, err := c.RequireAndConsume(t.Context(), alice, pay()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.RequireAndConsume(t.Context(), alice, pay()); !errors.As(err, &ue) || ue.Authorization.Allowed || deref(ue.Authorization.Reason) != "approval_required" {
		t.Fatalf("gated while billing is down: %v", err)
	}
	if errs := seen.all(); len(errs) != 0 {
		t.Fatalf("background failures: %v", errs)
	}
}

func TestRequireAndHoldSettlesInTheBackground(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI()
		f.then(routeDecide, heldReply(map[string]string{"llm_input_tokens": "allow", "llm_output_tokens": "deny"}))
		f.then(routeSettleHold1, apiError(http.StatusServiceUnavailable, "unavailable", "3"))
		seen := &errorsSeen{}
		c := newTestClient(t, f, seen)
		req := generate()
		req.TTL, req.EstimateMargin = 2*time.Minute, "0.5"
		h, err := c.RequireAndHold(t.Context(), alice, req)
		if err != nil {
			t.Fatal(err)
		}
		if h.ID != "hold_1" || h.Status != "held" || len(h.Lines) != 2 || h.ExpiresAt.IsZero() || !h.Decision.Allowed || h.Decision.EntitlementHold() == nil {
			t.Fatalf("the hold: %+v", h)
		}
		body := f.of(routeDecide)[0].decoded(t)
		lines, _ := body["lines"].([]any)
		first, _ := lines[0].(map[string]any)
		if body["mode"] != "hold" || body["hold_ttl"] != float64(120) || body["estimate_margin"] != "0.5" || len(lines) != 2 ||
			first["feature"] != "llm_input_tokens" || first["estimated"] != true || first["event_type"] != "llm_call" {
			t.Fatalf("the hold decision sent %v", body)
		}
		if _, ok := body["feature"]; ok {
			t.Fatalf("a hold sent a consume's feature: %v", body)
		}

		start := time.Now()
		if err := h.Settle(SettleLine{Feature: "llm_input_tokens", Quantity: "1830"}, SettleLine{Feature: "llm_output_tokens", Quantity: "412", Properties: map[string]any{"model": "m"}}); err != nil {
			t.Fatal(err)
		}
		if time.Since(start) != 0 {
			t.Fatal("Settle waited for billing")
		}
		if err := h.Release(); !errors.Is(err, ErrHoldClosed) {
			t.Fatalf("a release after the settle: %v", err)
		}
		if err := c.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		settles := f.of(routeSettleHold1)
		if len(settles) != 2 || string(settles[0].body) != string(settles[1].body) || time.Since(start) != 3*time.Second {
			t.Fatalf("%d settles in %v, want the 503 retried after its Retry-After", len(settles), time.Since(start))
		}
		settled := settles[0].decoded(t)
		sl, _ := settled["lines"].([]any)
		if len(sl) != 2 || sl[1].(map[string]any)["quantity"] != "412" || sl[1].(map[string]any)["properties"].(map[string]any)["model"] != "m" {
			t.Fatalf("the settle sent %v", settled)
		}
		if errs := seen.all(); len(errs) != 0 {
			t.Fatalf("background failures: %v", errs)
		}
	})
}

func TestAHoldIsReleasedAndItsFailuresReported(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI()
		f.then(routeDecide, heldReply(nil), heldReply(nil))
		f.then(routeSettleHold1, apiError(http.StatusConflict, "hold_closed", ""))
		seen := &errorsSeen{}
		c := newTestClient(t, f, seen)

		h, err := c.RequireAndHold(t.Context(), alice, generate())
		if err != nil {
			t.Fatal(err)
		}
		if err := h.Settle(SettleLine{Feature: "llm_cached_tokens", Quantity: "1"}); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("a feature the hold has not: %v", err)
		}
		if err := h.Settle(); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("no lines: %v", err)
		}
		if err := h.Release(); err != nil {
			t.Fatal(err)
		}
		if err := h.Release(); !errors.Is(err, ErrHoldClosed) {
			t.Fatalf("a second release: %v", err)
		}

		// A settle billing refuses is reported, not retried.
		h2, err := c.RequireAndHold(t.Context(), alice, generate())
		if err != nil {
			t.Fatal(err)
		}
		if err := h2.SettleHeld(); err != nil {
			t.Fatal(err)
		}
		if err := c.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		if n := len(f.of(routeReleaseHold1)); n != 1 {
			t.Fatalf("%d releases", n)
		}
		settled := f.of(routeSettleHold1)
		if len(settled) != 1 || !strings.Contains(string(settled[0].body), `"quantity":"2000"`) {
			t.Fatalf("SettleHeld sent %v", settled)
		}
		errs := seen.all()
		var be *BackgroundError
		if len(errs) != 1 || !errors.As(errs[0], &be) || be.Op != OpSettle || be.HoldID != "hold_1" || !errors.Is(errs[0], management.ErrConflict) {
			t.Fatalf("the refused settle reported %v", errs)
		}

		// After Close, nothing more is sent.
		if err := c.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		f.then(routeDecide, heldReply(nil))
		h3, err := c.RequireAndHold(t.Context(), alice, generate())
		if err != nil {
			t.Fatal(err)
		}
		if err := h3.Release(); !errors.Is(err, ErrClosed) {
			t.Fatalf("a release after Close: %v", err)
		}
	})
}

// pontive-spec 56 §5.5: a hold-mode decision refused by authorization
// releases the transaction's hold by transaction id, naming the payer as
// the decision did; hold_not_found is nothing to release.
func TestARefusalByAuthorizationReleasesTheTransactionsHold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI()
		refused := decision(map[string]any{
			"refused_by": "authorization", "reason": "delegation_inactive",
			"authorization": map[string]any{"allowed": false, "reason": "delegation_inactive"},
		})
		f.then(routeDecide, refused, refused)
		f.then(routeReleaseByTxn, raw(http.StatusOK, `{"object":"hold","id":"hold_0","status":"released"}`))
		seen := &errorsSeen{}
		c := newTestClient(t, f, seen)

		_, err := c.RequireAndHold(t.Context(), alice, generate())
		var refusedErr *AuthorizationRefusedError
		if !errors.As(err, &refusedErr) || refusedErr.Reason != management.ReasonDelegationInactive {
			t.Fatalf("RequireAndHold: %v", err)
		}
		req := generate()
		req.CustomerID = "cus_globex"
		if _, err := c.RequireAndHold(t.Context(), alice, req); !errors.As(err, &refusedErr) {
			t.Fatalf("RequireAndHold: %v", err)
		}
		if err := c.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		releases := f.of(routeReleaseByTxn)
		if len(releases) != 2 {
			t.Fatalf("%d releases by transaction, want 2", len(releases))
		}
		want := []map[string]any{
			{"transaction_id": "txn_1", "subject": map[string]any{"type": "organization", "id": "org_acme"}},
			{"transaction_id": "txn_1", "customer_id": "cus_globex"},
		}
		// The two releases run in the background, so they arrive in either
		// order.
		got := []map[string]any{releases[0].decoded(t), releases[1].decoded(t)}
		if !reflect.DeepEqual(got, want) && !reflect.DeepEqual(got, []map[string]any{want[1], want[0]}) {
			t.Fatalf("releases sent %v, want %v in either order", got, want)
		}
		if errs := seen.all(); len(errs) != 0 {
			t.Fatalf("hold_not_found was reported: %v", errs)
		}

		// A consume-mode refusal releases nothing.
		f.then(routeDecide, refused)
		if _, err := c.RequireAndConsume(t.Context(), alice, pay()); !errors.As(err, &refusedErr) {
			t.Fatal(err)
		}
		_ = c.Flush(t.Context())
		if n := len(f.of(routeReleaseByTxn)); n != 2 {
			t.Fatalf("a consume-mode refusal released a hold: %d", n)
		}
	})
}

func TestAHoldRefusalNamesTheRefusingLine(t *testing.T) {
	f := newFakeAPI()
	f.then(routeDecide, decision(map[string]any{
		"refused_by": "entitlement", "reason": "allowance_exhausted",
		"entitlement": map[string]any{
			"object": "entitlement_hold", "allowed": false, "reason": "allowance_exhausted", "feature": "llm_output_tokens", "hold": nil,
			"limit":      map[string]any{"allowance": "100000", "used": "99500", "remaining": "500", "limit": "hard", "overage": "block", "meter_id": "mtr_1"},
			"near_limit": false, "replayed": false, "warnings": []any{}, "on_unavailable": map[string]any{"llm_output_tokens": "deny"},
		},
	}))
	c := newTestClient(t, f, nil)
	_, err := c.RequireAndHold(t.Context(), alice, generate())
	var ent *EntitlementRefusedError
	if !errors.As(err, &ent) || ent.Feature != "llm_output_tokens" || ent.MeteredLimit() == nil || ent.MeteredLimit().Remaining != "500" {
		t.Fatalf("RequireAndHold: %#v", err)
	}
	if got := ent.ToolResultText("summarize"); got != `The tool "summarize" was not run: allowance used up (99500 of 100000 llm_output_tokens).` {
		t.Fatalf("ToolResultText: %s", got)
	}
	if n := len(f.of(routeReleaseByTxn)); n != 0 {
		t.Fatalf("an entitlement refusal released a hold: %d", n)
	}
}

// A hold-mode call let through while billing did not answer is recorded
// once billing answers: one record-only consume per settle line above zero,
// under the id a settle of the hold would give its event, with the held
// line's event type and properties and the settle line's merged over them.
// Its release goes by transaction id.
func TestAHoldLetThroughWhileBillingIsDownIsRecordedOnSettle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI()
		f.then(routeDecide, heldReply(map[string]string{"llm_input_tokens": "allow", "llm_output_tokens": "allow"}), entitlementUnavailable, entitlementUnavailable)
		f.then(routeConsume, apiError(http.StatusServiceUnavailable, "unavailable", "4"))
		seen := &errorsSeen{}
		c := newTestClient(t, f, seen)
		if _, err := c.RequireAndHold(t.Context(), alice, generate()); err != nil {
			t.Fatal(err)
		}

		req := generate()
		req.Lines = append(req.Lines, Line{Feature: "llm_input_tokens", Quantity: "50", EventType: "llm_call", Properties: map[string]any{"cache": "read"}})
		req.Lines[0].Properties = map[string]any{"model": "claude-x", "call": true}
		h, err := c.RequireAndHold(t.Context(), alice, req)
		if err != nil || h.ID != "" || !h.Decision.Unavailable || h.Decision.CustomerID != nil {
			t.Fatalf("on_unavailable allow: %+v, %v", h, err)
		}
		// The second input line takes held line 3; the first, settled at
		// zero, records nothing.
		if err := h.Settle(
			SettleLine{Feature: "llm_input_tokens", Quantity: "0"},
			SettleLine{Feature: "llm_output_tokens", Quantity: "412", Properties: map[string]any{"request_id": "req_1"}},
			SettleLine{Feature: "llm_input_tokens", Quantity: "40", Properties: map[string]any{"cache": "write"}},
		); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if err := c.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		consumes := f.of(routeConsume)
		if len(consumes) != 3 || time.Since(start) != 4*time.Second {
			t.Fatalf("%d record-only consumes in %v, want the 503 retried after its Retry-After", len(consumes), time.Since(start))
		}
		attributed := func(m map[string]any) map[string]any {
			m["subject"] = map[string]any{"type": "organization", "id": "org_acme"}
			m["actor"] = map[string]any{"type": "agent", "id": "agt_research", "instance": "pod-7f3"}
			m["on_behalf_of"] = map[string]any{"type": "user", "id": "user_alice"}
			m["record_only"] = true
			m["call_digest"] = generateDigest
			return m
		}
		output := attributed(map[string]any{
			"transaction_id": "txn_1:2", "feature": "llm_output_tokens", "quantity": "412", "event_type": "llm_call",
			"properties": map[string]any{"request_id": "req_1"},
		})
		input := attributed(map[string]any{
			"transaction_id": "txn_1:3", "feature": "llm_input_tokens", "quantity": "40", "event_type": "llm_call",
			"properties": map[string]any{"cache": "write"},
		})
		// The 503 ends the first attempt; the retry sends every line again.
		for i, want := range []map[string]any{output, output, input} {
			if got := consumes[i].decoded(t); !reflect.DeepEqual(got, want) {
				t.Fatalf("record-only consume %d\n%v\nwant\n%v", i+1, got, want)
			}
		}
		if n := len(f.of(routeHoldCreate)); n != 0 {
			t.Fatalf("%d holds made once billing answered", n)
		}
		// Every line recorded, the hold a lost answer may have left is
		// released by the transaction id.
		releases := f.of(routeReleaseByTxn)
		wantRelease := map[string]any{"subject": map[string]any{"type": "organization", "id": "org_acme"}, "transaction_id": "txn_1"}
		if len(releases) != 1 || !reflect.DeepEqual(releases[0].decoded(t), wantRelease) {
			t.Fatalf("releases by transaction: %v", releases)
		}

		h2, err := c.RequireAndHold(t.Context(), alice, generate())
		if err != nil {
			t.Fatal(err)
		}
		if err := h2.Release(); err != nil {
			t.Fatal(err)
		}
		_ = c.Flush(t.Context())
		if n := len(f.of(routeReleaseByTxn)); n != 2 {
			t.Fatalf("%d releases by transaction", n)
		}
		if errs := seen.all(); len(errs) != 0 {
			t.Fatalf("background failures: %v", errs)
		}
	})
}

// The call marker held on line 1 rides into the record of the settle line
// billing gives held line 1, and only there.
func TestALateHoldCarriesTheCallMarkerOnce(t *testing.T) {
	f := newFakeAPI()
	f.then(routeDecide, heldReply(map[string]string{"llm_input_tokens": "allow", "llm_output_tokens": "allow"}), entitlementUnavailable)
	c := newTestClient(t, f, nil)
	if _, err := c.RequireAndHold(t.Context(), alice, generate()); err != nil {
		t.Fatal(err)
	}
	req := generate()
	req.Lines[0].Properties = map[string]any{"model": "gpt-x", "call": true}
	req.Lines[1].Properties = map[string]any{"model": "gpt-x"}
	h, err := c.RequireAndHold(t.Context(), alice, req)
	if err != nil || !h.Decision.Unavailable {
		t.Fatalf("RequireAndHold: %+v, %v", h, err)
	}
	// More lines of a feature than the hold holds is refused, as billing's
	// settle refuses it, and leaves the hold open.
	twice := SettleLine{Feature: "llm_output_tokens", Quantity: "1"}
	if err := h.Settle(SettleLine{Feature: "llm_input_tokens", Quantity: "900"}, twice, twice); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("Settle, a line too many: %v", err)
	}
	if err := h.Settle(SettleLine{Feature: "llm_input_tokens", Quantity: "900", Properties: map[string]any{"call": true}}, SettleLine{Feature: "llm_output_tokens", Quantity: "40"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	consumes := f.of(routeConsume)
	if len(consumes) != 2 {
		t.Fatalf("%d record-only consumes", len(consumes))
	}
	first, second := consumes[0].decoded(t), consumes[1].decoded(t)
	if !reflect.DeepEqual(first["properties"], map[string]any{"model": "gpt-x", "call": true}) || first["transaction_id"] != "txn_1:1" {
		t.Fatalf("line 1: %v", first)
	}
	if !reflect.DeepEqual(second["properties"], map[string]any{"model": "gpt-x"}) || second["transaction_id"] != "txn_1:2" {
		t.Fatalf("line 2: %v", second)
	}
}

func TestCloseAbandonsWhatIsStillRetrying(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeAPI()
		f.then(routeDecide, heldReply(nil))
		for range 20 {
			f.then(routeReleaseHold1, apiError(http.StatusServiceUnavailable, "unavailable", "30"))
		}
		seen := &errorsSeen{}
		c := newTestClient(t, f, seen)
		h, err := c.RequireAndHold(t.Context(), alice, generate())
		if err != nil {
			t.Fatal(err)
		}
		if err := h.Release(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
		defer cancel()
		if err := c.Close(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Close: %v", err)
		}
		errs := seen.all()
		var be *BackgroundError
		if len(errs) != 1 || !errors.As(errs[0], &be) || be.Op != OpRelease || !errors.Is(errs[0], management.ErrServer) {
			t.Fatalf("the abandoned release reported %v", errs)
		}
		if n := len(f.of(routeReleaseHold1)); n != 2 {
			t.Fatalf("%d releases in 45s with Retry-After 30", n)
		}
	})
}

// A call let through is recorded whatever its allowance: the record-only
// consume decides nothing. Only a validation error refuses it, which is
// reported and not retried, the hold's other lines still recorded.
func TestALateWriteBillingRefusesIsReported(t *testing.T) {
	f := newFakeAPI()
	f.then(routeDecide, raw(http.StatusOK, allowedConsumeReply), entitlementUnavailable)
	f.then(routeConsume, apiError(http.StatusUnprocessableEntity, "quantity_invalid", ""))
	seen := &errorsSeen{}
	c := newTestClient(t, f, seen)
	if _, err := c.RequireAndConsume(t.Context(), alice, pay()); err != nil {
		t.Fatal(err)
	}
	if d, err := c.RequireAndConsume(t.Context(), alice, pay()); err != nil || !d.Unavailable {
		t.Fatalf("on_unavailable allow: %v", err)
	}
	if err := c.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	errs := seen.all()
	var be *BackgroundError
	if len(errs) != 1 || !errors.As(errs[0], &be) || be.Op != OpConsume || be.TransactionID != "txn_1" || !errors.Is(errs[0], management.ErrUnprocessable) {
		t.Fatalf("reported %v", errs)
	}
	if n := len(f.of(routeConsume)); n != 1 {
		t.Fatalf("a refusal was retried: %d consumes", n)
	}

	// In hold mode the line billing refuses is reported once the others
	// are recorded, and the hold is left to expire, not released.
	f.then(routeDecide, heldReply(map[string]string{"llm_input_tokens": "allow", "llm_output_tokens": "allow"}), entitlementUnavailable)
	f.then(routeConsume, apiError(http.StatusUnprocessableEntity, "field_invalid_format", ""))
	if _, err := c.RequireAndHold(t.Context(), alice, generate()); err != nil {
		t.Fatal(err)
	}
	h, err := c.RequireAndHold(t.Context(), alice, generate())
	if err != nil || !h.Decision.Unavailable {
		t.Fatalf("RequireAndHold: %+v, %v", h, err)
	}
	if err := h.Settle(SettleLine{Feature: "llm_input_tokens", Quantity: "900"}, SettleLine{Feature: "llm_output_tokens", Quantity: "40"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	errs = seen.all()
	if len(errs) != 2 || !errors.As(errs[1], &be) || be.Op != OpSettle || !errors.Is(errs[1], management.ErrUnprocessable) {
		t.Fatalf("reported %v", errs)
	}
	if consumes := f.of(routeConsume); len(consumes) != 3 || consumes[2].decoded(t)["transaction_id"] != "txn_1:2" {
		t.Fatalf("the other line was not recorded: %d consumes", len(consumes))
	}
	if n := len(f.of(routeReleaseByTxn)); n != 0 {
		t.Fatalf("%d releases after a refused line", n)
	}
}
