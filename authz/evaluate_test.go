package authz

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/pontivehq/pontive-go/approval"
)

// Evaluate says why a check was denied: the answer's context.reason and,
// for a delegated principal, the side that refused. Check's bool is the
// same answer.
func TestEvaluateNamesWhyACheckWasDenied(t *testing.T) {
	ctx := context.Background()
	inv := Resource{Type: "invoice", ID: "inv42"}
	for _, c := range []struct {
		name string
		body string
		want Evaluation
	}{
		{"allowed", `{"decision":true}`, Evaluation{Allowed: true}},
		{"denied, no reason", `{"decision":false}`, Evaluation{}},
		{"not permitted", `{"decision":false,"context":{"reason":"not_permitted"}}`, Evaluation{Reason: "not_permitted"}},
		{"not permitted, the actor side", `{"decision":false,"context":{"reason":"not_permitted","refused_side":"actor"}}`,
			Evaluation{Reason: "not_permitted", RefusedSide: "actor"}},
		{"not permitted, both sides", `{"decision":false,"context":{"reason":"not_permitted","refused_side":"both"}}`,
			Evaluation{Reason: "not_permitted", RefusedSide: "both"}},
		{"delegation inactive", `{"decision":false,"context":{"reason":"delegation_inactive"}}`, Evaluation{Reason: "delegation_inactive"}},
		{"outside the organization", `{"decision":false,"context":{"reason":"outside_organization"}}`, Evaluation{Reason: "outside_organization"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			az := hostAnswering(t, 200, c.body)
			for _, opts := range [][]CheckOptions{nil, {{Approval: &approval.Context{Summary: "Pay INV-0042"}}}} {
				ev, err := az.Evaluate(ctx, agent, "invoice_pay", inv, opts...)
				if err != nil || !reflect.DeepEqual(ev, c.want) {
					t.Fatalf("Evaluate %v: %+v, %v; want %+v", opts, ev, err, c.want)
				}
				ok, err := az.Check(ctx, agent, "invoice_pay", inv, opts...)
				if err != nil || ok != c.want.Allowed {
					t.Fatalf("Check %v: %v, %v", opts, ok, err)
				}
			}
		})
	}
}

// A refusal for approval is Check's *ApprovalRequiredError, with the
// Evaluation of its reason.
func TestEvaluateAnswersAnApprovalAsCheckDoes(t *testing.T) {
	h := newAuthzHost(t)
	h.gated["inv42"] = approval.ReasonRequired
	c := h.client(t)
	ev, err := c.Evaluate(context.Background(), agent, "invoice_pay", Resource{Type: "invoice", ID: "inv42"}, CheckOptions{Approval: &approval.Context{}})
	var ar *ApprovalRequiredError
	if !errors.As(err, &ar) || !errors.Is(err, approval.ErrRequired) || ar.URL() == "" || errors.Is(err, ErrUnavailable) {
		t.Fatalf("Evaluate: %v", err)
	}
	if !reflect.DeepEqual(ev, Evaluation{Reason: approval.ReasonRequired}) {
		t.Fatalf("Evaluate: %+v", ev)
	}
}

// The scopes that deny a check are named, whether they denied it before
// anything was asked or held Pontive's answer to them.
func TestEvaluateNamesTheMissingScopes(t *testing.T) {
	h := newAuthzHost(t)
	h.allowed["doc_1"] = true
	c := h.client(t)
	ctx := context.Background()
	doc := Resource{Type: "doc", ID: "doc_1"}

	ev, err := c.Evaluate(ctx, agent, "doc:read", doc, CheckOptions{Scopes: []string{"docs:read", "docs:write", "docs:share"}, Approval: &approval.Context{}})
	if err != nil || ev.Allowed || !reflect.DeepEqual(ev.MissingScopes, []string{"docs:write", "docs:share"}) || ev.Reason != "" {
		t.Fatalf("before asking: %+v, %v", ev, err)
	}
	if len(h.bodies) != 0 {
		t.Fatalf("a check its scopes refuse was asked: %v", h.bodies)
	}

	// A check by token is held to the scopes Pontive echoes.
	h.echo = "docs:read"
	scoped := *agent
	scoped.Scopes = []string{"docs:read", "docs:write"}
	ev, err = c.Evaluate(ctx, &scoped, "doc:read", doc, CheckOptions{Scopes: []string{"docs:write"}})
	if err != nil || ev.Allowed || !reflect.DeepEqual(ev.MissingScopes, []string{"docs:write"}) || len(h.bodies) != 1 {
		t.Fatalf("held to the echoed scopes: %+v, %v", ev, err)
	}
	h.echo = "docs:read docs:write"
	if ev, err = c.Evaluate(ctx, &scoped, "doc:read", doc, CheckOptions{Scopes: []string{"docs:write"}}); err != nil || !ev.Allowed || ev.MissingScopes != nil {
		t.Fatalf("with every scope: %+v, %v", ev, err)
	}
}

// A check the host did not answer is an *UnavailableError from Evaluate,
// an action check's too, never an approval's refusal; Check still answers
// an action check's approval_unavailable, with the same cause, and any
// other check's as the cause itself.
func TestEvaluateTellsAnUnansweredCheckApart(t *testing.T) {
	ctx := context.Background()
	inv := Resource{Type: "invoice", ID: "inv42"}
	for _, c := range []struct {
		name        string
		status      int
		body        string
		causeStatus int // the *Error's status the cause carries; 0 for none
	}{
		{"401 credential refused", 401, `{"error":{"code":"invalid_token","message":"the secret key is revoked"}}`, 401},
		{"403 no sys:authz:check", 403, `{"error":{"code":"forbidden","message":"missing sys:authz:check"}}`, 403},
		{"500", 500, `{"error":{"code":"internal"}}`, 500},
		{"503", 503, `<html>Service Unavailable</html>`, 503},
		{"200 not JSON", 200, `<html>a captive portal</html>`, 0},
		{"unreachable", 0, ``, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			az := hostAnswering(t, c.status, c.body)
			for _, action := range []bool{true, false} {
				var opts []CheckOptions
				if action {
					opts = []CheckOptions{{Approval: &approval.Context{}}}
				}
				ev, err := az.Evaluate(ctx, agent, "invoice_pay", inv, opts...)
				var un *UnavailableError
				var ar *ApprovalRequiredError
				if !errors.As(err, &un) || !errors.Is(err, ErrUnavailable) || errors.As(err, &ar) || errors.Is(err, approval.ErrUnavailable) || !reflect.DeepEqual(ev, Evaluation{}) {
					t.Fatalf("Evaluate, action %v: %+v, %v", action, ev, err)
				}
				var e *Error
				if got := errors.As(err, &e); got != (c.causeStatus != 0) || (got && e.Status != c.causeStatus) {
					t.Fatalf("Evaluate, action %v: the cause %v", action, un.Err)
				}

				_, cerr := az.Check(ctx, agent, "invoice_pay", inv, opts...)
				switch {
				case action && (!errors.As(cerr, &ar) || ar.Reason != approval.ReasonUnavailable || ar.Message != un.Err.Error()):
					t.Fatalf("Check, an action check: %v", cerr)
				case !action && (cerr == nil || cerr.Error() != un.Err.Error() || errors.Is(cerr, ErrUnavailable)):
					t.Fatalf("Check: %v, want %v", cerr, un.Err)
				}
			}
		})
	}

	// The principal's token and the agent's refusals are answers: *Error.
	for code, sentinel := range map[string]error{"invalid_token": ErrInvalidToken, "actor_refused": ErrActorRefused, "actor_invalid": ErrActorInvalid} {
		az := hostAnswering(t, 400, `{"error":{"code":"`+code+`","message":"no"}}`)
		_, err := az.Evaluate(ctx, agent, "invoice_pay", inv, CheckOptions{Approval: &approval.Context{}})
		var e *Error
		if !errors.Is(err, sentinel) || !errors.As(err, &e) || errors.Is(err, ErrUnavailable) {
			t.Fatalf("%s: %v", code, err)
		}
	}

	// A context that ends is the context's error.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := hostAnswering(t, 200, `{}`).Evaluate(cctx, agent, "invoice_pay", inv, CheckOptions{Approval: &approval.Context{}}); !errors.Is(err, context.Canceled) || errors.Is(err, ErrUnavailable) {
		t.Fatalf("canceled: %v", err)
	}
}

// Check's approval_unavailable reads as it always has.
func TestCheckApprovalUnavailableMessage(t *testing.T) {
	_, err := hostAnswering(t, 500, `{"error":{"code":"internal"}}`).Check(context.Background(), agent, "invoice_pay",
		Resource{Type: "invoice", ID: "inv42"}, CheckOptions{Approval: &approval.Context{}})
	const want = "pontive: approval_unavailable for invoice_pay (authz 500 internal: authorization request failed: 500)"
	if err == nil || err.Error() != want {
		t.Fatalf("%v\nwant %s", err, want)
	}
}
