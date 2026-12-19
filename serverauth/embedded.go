package serverauth

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/pontivehq/pontive-go/internal/oidc"
)

// Embedded sign-in (pontive-spec 52): the sign-in and sign-up widgets on the
// app's own page, in server mode. The widget calls the frontend API through
// the SDK's route; its flow's start is bound here to an authorization request
// the server pushes with the client secret, and the completed flow sends the
// browser to the callback route with a code, which the server redeems. No
// token ever reaches the page.

// maxStartBody bounds a flow start's body, a few hundred bytes from the widget.
const maxStartBody = 1 << 20

// askedAuthorizationRequest is what a start asks the SDK to put on the
// authorization request it pushes: strings only, anything else ignored.
type askedAuthorizationRequest struct {
	returnTo       string
	organizationID string
	loginHint      string
	inviteToken    string
}

func askedFrom(raw json.RawMessage) askedAuthorizationRequest {
	var fields map[string]any
	if json.Unmarshal(raw, &fields) != nil {
		return askedAuthorizationRequest{}
	}
	str := func(key string) string { s, _ := fields[key].(string); return s }
	return askedAuthorizationRequest{
		returnTo:       str("return_to"),
		organizationID: str("organization_id"),
		loginHint:      str("login_hint"),
		inviteToken:    str("invite_token"),
	}
}

// fromThisOrigin is whether a request comes from a page on this app's own
// origin: the browser's Sec-Fetch-Site, else a matching Origin. Neither, and
// it is refused: a page on another site must not start a sign-in here.
func (s *serverMode) fromThisOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
		return site == "same-origin"
	}
	return r.Header.Get("Origin") == publicOrigin(s.cfg, r)
}

// startFlow answers POST {BasePath}/v1/frontend/authflows/{intent}/start
// (pontive-spec 52 §14.2), an embedded flow's start, one request from the
// page. The widget sends what the authorization request should carry as
// authorization_request; this pushes the request, sends the start on bound to
// it (request_uri) by the forwarder's rules, and answers the auth server's
// response with the sign-in's transaction cookie, which the callback route
// reads when the flow ends in a code. A request_uri refused on the way
// (invalid_request_uri) is pushed again once.
func (s *serverMode) startFlow(w http.ResponseWriter, r *http.Request, upstreamPath string) {
	if !s.fromThisOrigin(r) {
		writeJSON(w, http.StatusForbidden, oauthErrorBody("forbidden", "only a page on this app's origin can start a sign-in here"))
		return
	}
	// A builder preview signs in through the hosted preview callback in a
	// popup; an embedded flow's code goes to this app's callback in the page
	// itself, which a preview's host is not registered for.
	if s.usesPreviewCallback(r) {
		writeJSON(w, http.StatusNotImplemented, oauthErrorBody("unsupported_on_preview",
			"embedded sign-in is not available on an app builder's preview; sign in through "+s.cfg.basePath+"/login"))
		return
	}

	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxStartBody))
	var body map[string]json.RawMessage
	if err == nil {
		err = json.Unmarshal(raw, &body)
	}
	if err != nil || body == nil {
		writeJSON(w, http.StatusBadRequest, oauthErrorBody("invalid_request", "a flow's start is a JSON object"))
		return
	}
	asked := askedFrom(body["authorization_request"])
	delete(body, "authorization_request")

	for attempt := 1; ; attempt++ {
		tx, requestURI, ok := s.pushFor(w, r, asked)
		if !ok {
			return
		}
		body["request_uri"], _ = json.Marshal(requestURI)
		payload, err := json.Marshal(body)
		if err != nil {
			s.cfg.logger.Error("[pontive] could not write the flow's start", "error", err)
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		res, err := s.forward(r, upstreamPath, payload)
		if err != nil {
			s.badGateway(w, err)
			return
		}
		text, err := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if err != nil {
			s.badGateway(w, err)
			return
		}
		if attempt == 1 && requestURIRefused(res.StatusCode, text) {
			continue
		}

		// The flow cookie the auth server set, then, once the flow is
		// started, the sign-in's transaction.
		var txCookie []string
		if res.StatusCode >= 200 && res.StatusCode <= 299 {
			cookie, err := s.withSignIn(r, tx)
			if err != nil {
				s.cfg.logger.Error("[pontive] could not seal the sign-in transaction", "error", err)
				http.Error(w, "internal server error", http.StatusInternalServerError)
				return
			}
			txCookie = append(txCookie, cookie)
		}
		writeDownstream(w, res, txCookie...)
		_, _ = w.Write(text)
		return
	}
}

// pushFor builds a sign-in's transaction as the login route does, marked
// embedded, and pushes its authorization request with the client's
// credentials. The request's return_to, organization_id, login_hint and
// invite_token are the start's; the flow takes them from the request, so the
// page cannot widen it. On a failed push it writes the answer and reports
// false.
func (s *serverMode) pushFor(w http.ResponseWriter, r *http.Request, asked askedAuthorizationRequest) (transaction, string, bool) {
	tx := transaction{
		State:       oidc.RandomValue(),
		Verifier:    oidc.RandomValue(),
		Nonce:       oidc.RandomValue(),
		ReturnTo:    safePath(asked.returnTo, s.cfg.afterSignInPath),
		RedirectURI: s.redirectURI(r),
		Embedded:    true,
	}
	pushed, err := s.provider.PushAuthorizationRequest(r.Context(), s.cfg.clientSecret, oidc.AuthParams{
		ClientID:       s.cfg.clientID,
		RedirectURI:    tx.RedirectURI,
		Scopes:         s.cfg.scopes,
		State:          tx.State,
		Nonce:          tx.Nonce,
		CodeChallenge:  oidc.PKCEChallenge(tx.Verifier),
		Prompt:         s.cfg.prompt,
		OrganizationID: asked.organizationID,
		LoginHint:      asked.loginHint,
		Resource:       s.cfg.resource,
		InviteToken:    asked.inviteToken,
	}, publicOrigin(s.cfg, r)+s.cfg.basePath)
	if err == nil {
		return tx, pushed.RequestURI, true
	}

	var unsupported *oidc.PushedAuthorizationUnsupportedError
	var refused *oidc.PushedAuthorizationError
	switch {
	case errors.As(err, &unsupported):
		s.cfg.logger.Warn("[pontive] embedded sign-in needs pushed authorization requests", "error", err)
		writeJSON(w, http.StatusNotImplemented, oauthErrorBody("par_unsupported", err.Error()))
	case errors.As(err, &refused):
		s.cfg.logger.Warn("[pontive] the issuer refused the pushed authorization request", "error", err)
		description := refused.Description
		if description == "" {
			description = "the issuer refused the authorization request"
		}
		writeJSON(w, http.StatusBadGateway, oauthErrorBody(refused.Code, description))
	default:
		s.cfg.logger.Warn("[pontive] could not push the authorization request", "error", err)
		writeJSON(w, http.StatusBadGateway, oauthErrorBody("server_error", "could not reach the issuer"))
	}
	return transaction{}, "", false
}

// requestURIRefused is whether a start refused its request_uri as spent,
// expired or another app's: the code invalid_request_uri, or a message that
// leads with it (identity-svc's wording, which a gateway may pass on under a
// generic code). Read as the browser SDK reads an error body: an
// {error: {code, message}} envelope, flat code and message, or OAuth's error
// and error_description.
func requestURIRefused(status int, text []byte) bool {
	if status < 400 {
		return false
	}
	var flat map[string]any
	if json.Unmarshal(text, &flat) != nil || flat == nil {
		return false
	}
	envelope, _ := flat["error"].(map[string]any)
	first := func(values ...any) any {
		for _, v := range values {
			if v != nil {
				return v
			}
		}
		return nil
	}
	var code, message any
	if envelope != nil {
		code, message = envelope["code"], envelope["message"]
	}
	var oauthCode any
	if s, ok := flat["error"].(string); ok {
		oauthCode = s
	}
	code = first(code, flat["code"], oauthCode)
	message = first(message, flat["message"], flat["error_description"])
	if c, ok := code.(string); ok && c == "invalid_request_uri" {
		return true
	}
	m, ok := message.(string)
	return ok && strings.HasPrefix(m, "invalid_request_uri:")
}

// revokeEmbedded revokes an embedded session's refresh token with the
// client's credentials, which ends the session the app holds at the issuer
// (pontive-spec 52 §7). Logged only: a failure must not stop the local
// sign-out.
func (s *serverMode) revokeEmbedded(r *http.Request, stored *storedSession) {
	if stored.RefreshToken == "" {
		s.cfg.logger.Warn("[pontive] the embedded session has no refresh token to revoke; its issuer session ends when it expires")
		return
	}
	status, err := s.provider.RevokeToken(r.Context(), s.cfg.clientID, s.cfg.clientSecret, stored.RefreshToken, "refresh_token")
	switch {
	case err != nil:
		s.cfg.logger.Warn("[pontive] could not reach the issuer to revoke the embedded session", "error", err)
	case status == 0:
		s.cfg.logger.Warn("[pontive] the issuer offers no revocation_endpoint; the embedded session ends when it expires")
	case status < 200 || status > 299:
		s.cfg.logger.Warn("[pontive] revoking the embedded session's refresh token was refused", "status", status)
	}
}

func oauthErrorBody(code, description string) map[string]string {
	return map[string]string{"error": code, "error_description": description}
}

// writeJSON writes a JSON answer no cache keeps.
func writeJSON(w http.ResponseWriter, status int, body any) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
