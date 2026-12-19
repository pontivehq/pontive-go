package mcpsdk_test

import (
	"strings"
	"testing"

	"github.com/pontivehq/pontive-go/providertoken"
)

const connectURL = "https://acme.auth.us.pontive.test/connect?request=eyJhbGciOiJIUzI1NiJ9.e30.c2ln"

func notConnected() *providertoken.InteractionRequiredError {
	return &providertoken.InteractionRequiredError{
		Status: 400, Reason: providertoken.ReasonAccountNotConnected, InteractionURI: connectURL, AppID: "app_cal", Connection: "google",
	}
}

func (f *fixture) seen(i int) (state string, responses int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[i].RequestState, len(f.calls[i].InputResponses)
}

func TestInteractionToolErrorWhenTheClientCannotElicit(t *testing.T) {
	for _, version := range []string{legacy, ""} {
		for _, tool := range []string{"read_calendar", "raw_calendar"} {
			f := newFixture(t, version, true, handlerLayer)
			f.interactions = []error{notConnected()}
			text, isError := f.connect(t, f.agentToken("files:read"), "").call(t, tool, map[string]any{})
			if !isError || text != notConnected().ToolResultText() || f.ran() != 1 {
				t.Fatalf("%q %s: %v %q, ran %d", version, tool, isError, text, f.ran())
			}
		}
	}
}

func TestInteractionElicitsThenRunsTheToolOnce(t *testing.T) {
	// 2025-11-25 sends elicitation/create during the call; 2026-07-28 answers
	// input required, and the client's retry carries the answer.
	for _, version := range []string{legacy, ""} {
		for _, tool := range []string{"read_calendar", "raw_calendar"} {
			f := newFixture(t, version, true, handlerLayer)
			f.interactions = []error{notConnected()}
			c := f.connect(t, f.agentToken("files:read"), "accept")
			text, isError := c.call(t, tool, map[string]any{"day": "tomorrow"})
			if isError || !strings.HasPrefix(text, "calendar") || f.ran() != 2 {
				t.Fatalf("%q %s: %v %q, ran %d", version, tool, isError, text, f.ran())
			}
			if len(c.elicited) != 1 {
				t.Fatalf("%q %s: elicited %d", version, tool, len(c.elicited))
			}
			e := c.elicited[0]
			if e.Mode != "url" || e.URL != connectURL || e.Message != notConnected().ElicitationMessage() || e.ElicitationID == "" {
				t.Fatalf("%q %s: %+v", version, tool, e)
			}
			// The retry sees none of the elicitation's answer or state.
			if state, responses := f.seen(1); state != "" || responses != 0 {
				t.Fatalf("%q %s: the tool saw %q and %d responses", version, tool, state, responses)
			}
		}
	}
}

func TestInteractionApprovalElicitsTheApprovalPage(t *testing.T) {
	approvalRequired := &providertoken.InteractionRequiredError{
		Status: 400, Reason: providertoken.ReasonApprovalRequired, InteractionURI: approvalURL, ApprovalRequestID: "apr_1", AppID: "app_cal", Connection: "google",
	}
	f := newFixture(t, legacy, true, handlerLayer)
	f.interactions = []error{approvalRequired}
	c := f.connect(t, f.agentToken("files:read"), "accept")
	if _, isError := c.call(t, "read_calendar", map[string]any{}); isError || f.ran() != 2 {
		t.Fatalf("%v, ran %d", isError, f.ran())
	}
	if e := c.elicited[0]; e.URL != approvalURL || e.ElicitationID != "apr_1" || e.Message != approvalRequired.ElicitationMessage() {
		t.Fatalf("%+v", e)
	}
}

func TestInteractionRetriesOnlyOnce(t *testing.T) {
	for _, version := range []string{legacy, ""} {
		f := newFixture(t, version, true, handlerLayer)
		f.interactions = []error{notConnected(), notConnected()}
		c := f.connect(t, f.agentToken("files:read"), "accept")
		text, isError := c.call(t, "read_calendar", map[string]any{})
		if !isError || text != notConnected().ToolResultText() || f.ran() != 2 || len(c.elicited) != 1 {
			t.Fatalf("%q: %v %q, ran %d, elicited %d", version, isError, text, f.ran(), len(c.elicited))
		}
	}
}

func TestInteractionDeclinedOrFailed(t *testing.T) {
	for _, tc := range []struct{ version, answer string }{{legacy, "decline"}, {legacy, "cancel"}, {legacy, "fail"}, {"", "decline"}, {"", "cancel"}} {
		f := newFixture(t, tc.version, true, handlerLayer)
		f.interactions = []error{notConnected()}
		c := f.connect(t, f.agentToken("files:read"), tc.answer)
		text, isError := c.call(t, "read_calendar", map[string]any{})
		if !isError || text != notConnected().ToolResultText() || f.ran() != 1 || len(c.elicited) != 1 {
			t.Fatalf("%q %s: %v %q, ran %d, elicited %d", tc.version, tc.answer, isError, text, f.ran(), len(c.elicited))
		}
	}
}

func TestInteractionWithoutALinkIsNotElicited(t *testing.T) {
	ie := notConnected()
	ie.InteractionURI = ""
	f := newFixture(t, legacy, true, handlerLayer)
	f.interactions = []error{ie}
	c := f.connect(t, f.agentToken("files:read"), "accept")
	text, isError := c.call(t, "read_calendar", map[string]any{})
	if !isError || text != ie.ToolResultText() || !strings.Contains(text, "sign in to the app with google") || len(c.elicited) != 0 || f.ran() != 1 {
		t.Fatalf("%v %q, elicited %d, ran %d", isError, text, len(c.elicited), f.ran())
	}
}

func TestInteractionOnAGatedToolSpendsOneCheck(t *testing.T) {
	// book_meeting is gated: its approval check lets the call through once,
	// and the run after the user connected is not checked again: during the
	// call on 2025-11-25, by the continuation the retry echoes on 2026-07-28.
	for _, version := range []string{legacy, ""} {
		f := newFixture(t, version, true, handlerLayer)
		f.authz.answers = requiredAfter()
		f.interactions = []error{notConnected()}
		c := f.connect(t, f.agentToken("files:write"), "accept")
		text, isError := c.call(t, "book_meeting", map[string]any{"at": "10:00"})
		if isError || text != "calendar for user_alice" || f.ran() != 2 || len(f.authz.contexts()) != 1 || len(c.elicited) != 1 {
			t.Fatalf("%q: %v %q, ran %d, checks %d, elicited %d", version, isError, text, f.ran(), len(f.authz.contexts()), len(c.elicited))
		}
		if state, responses := f.seen(1); state != "" || responses != 0 {
			t.Fatalf("%q: the tool saw %q and %d responses", version, state, responses)
		}
	}
}
