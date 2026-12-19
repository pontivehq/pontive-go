package serverauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/pontivehq/pontive-go/internal/oidc"
	"github.com/pontivehq/pontive-go/internal/seal"
	"github.com/pontivehq/pontive-go/internal/urlx"
)

const (
	defaultAccessTTL = 900 * time.Second
	transactionTTL   = 600 * time.Second
	idTokenLeeway    = 60 * time.Second
	// pendingSignInsKept is how many sign-ins one browser can have pending at
	// once, each completed by its own state: a tab's, another tab's, a start
	// begun for the page a switch goes to. A new one is added in front; past
	// this many, the oldest goes.
	pendingSignInsKept = 4
	// transactionCookieBytes bounds the transaction cookie's name and value,
	// under what every browser keeps.
	transactionCookieBytes = 3800
)

// storedSession is what the session cookie holds: the session plus the
// refresh token, which the app never sees. The JSON is @pontive/server's, so a
// cookie one SDK seals another reads.
type storedSession struct {
	User         storedUser `json:"user"`
	AccessToken  string     `json:"accessToken"`
	RefreshToken string     `json:"refreshToken,omitempty"`
	// ExpiresAt is epoch milliseconds, as @pontive/server writes it.
	ExpiresAt int64  `json:"expiresAt"`
	SessionID string `json:"sessionId,omitempty"`
	// Embedded: signed in by a flow on the app's own page (pontive-spec 52).
	// The session at the issuer is held by this app alone, so logout ends it
	// by revoking the refresh token rather than at the end-session endpoint.
	Embedded bool `json:"embedded,omitempty"`
}

type storedUser struct {
	ID            string `json:"id"`
	Email         string `json:"email,omitempty"`
	Name          string `json:"name,omitempty"`
	Username      string `json:"username,omitempty"`
	Picture       string `json:"picture,omitempty"`
	EmailVerified bool   `json:"emailVerified"`
}

// pendingSignIns is what the transaction cookie holds: the sign-ins pending
// in this browser, newest first. The JSON is @pontive/server's.
type pendingSignIns struct {
	Pending []transaction `json:"pending"`
}

// transaction is a sign-in in progress, one of the pending ones in the
// transaction cookie.
type transaction struct {
	State    string `json:"state"`
	Verifier string `json:"verifier"`
	Nonce    string `json:"nonce"`
	ReturnTo string `json:"returnTo"`
	// Popup: started in a popup (login?popup=1); the callback hands back to
	// the opener rather than redirecting.
	Popup bool `json:"popup,omitempty"`
	// RedirectURI is the redirect_uri the authorization request named, which
	// the token request repeats.
	RedirectURI string `json:"redirectUri,omitempty"`
	// PreviewCallback: the redirect_uri was the auth domain's hosted preview callback.
	PreviewCallback bool `json:"previewCallback,omitempty"`
	// Embedded: started by a flow's start on the app's own page
	// (pontive-spec 52 §14.2).
	Embedded bool `json:"embedded,omitempty"`
	// At is when the sign-in began, epoch milliseconds.
	At int64 `json:"at"`
}

// serverMode is a confidential app holding its own session.
type serverMode struct {
	cfg         *resolved
	provider    *oidc.Provider
	txCookie    string
	coordinator *coordinator
	// issuerOrigin and forwarder carry the frontend API to the issuer.
	issuerOrigin *url.URL
	forwarder    *http.Client
}

func newServerMode(cfg *resolved) *serverMode {
	issuer, _ := url.Parse(cfg.issuer)
	return &serverMode{
		cfg:          cfg,
		provider:     oidc.New(cfg.issuer, cfg.client, cfg.logger, cfg.now),
		txCookie:     cfg.cookieName + "_tx",
		coordinator:  newCoordinator(cfg.now),
		issuerOrigin: &url.URL{Scheme: issuer.Scheme, Host: issuer.Host},
		forwarder:    forwardingClient(cfg.client),
	}
}

func (s *serverMode) attrs(r *http.Request, maxAge time.Duration) cookieAttrs {
	origin := publicOrigin(s.cfg, r)
	// On an app builder's preview host the page is framed on the builder's
	// site, where a Lax cookie is never sent.
	crossSite := s.cfg.iframeSafe == ModeAlways
	if s.cfg.iframeSafe == ModeAuto {
		if u, err := url.Parse(origin); err == nil && isBuilderPreviewHost(u.Hostname()) {
			crossSite = true
		}
	}
	secs := int(maxAge / time.Second)
	if crossSite {
		return cookieAttrs{maxAge: secs, secure: true, sameSiteNone: true}
	}
	secure := strings.HasPrefix(origin, "https:")
	if s.cfg.secureCookies != nil {
		secure = *s.cfg.secureCookies
	}
	return cookieAttrs{maxAge: secs, secure: secure}
}

func (s *serverMode) usesPreviewCallback(r *http.Request) bool {
	return s.cfg.previewCallback == ModeAlways ||
		(s.cfg.previewCallback == ModeAuto && builderPreviewPreset(publicOrigin(s.cfg, r)) != "")
}

func (s *serverMode) callbackURL(r *http.Request) string {
	return publicOrigin(s.cfg, r) + s.cfg.basePath + "/callback"
}

func (s *serverMode) redirectURI(r *http.Request) string {
	if s.usesPreviewCallback(r) {
		return previewCallbackRedirectURI(s.cfg.issuer, publicOrigin(s.cfg, r))
	}
	if s.cfg.redirectURI != "" {
		return s.cfg.redirectURI
	}
	return s.callbackURL(r)
}

func (s *serverMode) toSignIn(r *http.Request, errorCode string) string {
	u := resolveOn(publicOrigin(s.cfg, r), s.cfg.signInPath)
	if errorCode != "" {
		q := u.Query()
		q.Set("error", errorCode)
		u.RawQuery = q.Encode()
	}
	return u.String()
}

func (s *serverMode) loginURL(r *http.Request, returnTo string) string {
	u := resolveOn(publicOrigin(s.cfg, r), s.cfg.basePath+"/login")
	if returnTo != "" {
		q := u.Query()
		q.Set("returnTo", returnTo)
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// failedSignIn is where a failed sign-in lands: the app's sign-in page when it
// ran there (embedded) or the app named one, else the SDK's error page, since
// an app that signs in on the hosted page has no /login.
func (s *serverMode) failedSignIn(r *http.Request, errorCode string, tx *transaction) string {
	if (tx != nil && tx.Embedded) || s.cfg.ownSignInPage {
		return s.toSignIn(r, errorCode)
	}
	u := resolveOn(publicOrigin(s.cfg, r), s.cfg.basePath+"/"+SignInErrorRoute)
	q := url.Values{}
	q.Set("error", signInErrorCode(errorCode))
	if tx != nil && tx.ReturnTo != "" {
		q.Set("returnTo", tx.ReturnTo)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func (s *serverMode) signInError(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	writeSignInErrorPage(w, q.Get("error"), s.loginURL(r, safePath(q.Get("returnTo"), s.cfg.afterSignInPath)))
}

func (s *serverMode) readStored(j *jar) *storedSession {
	raw, ok := readChunked(j, s.cfg.cookieName)
	if !ok {
		return nil
	}
	var stored storedSession
	if !seal.Unseal(raw, s.cfg.sessionSecret, &stored, s.cfg.now()) {
		s.cfg.logger.Warn("[pontive] session cookie could not be read (sealed with another secret, expired, or truncated)")
		return nil
	}
	return &stored
}

func (s *serverMode) writeStored(j *jar, stored *storedSession, r *http.Request) ([]string, error) {
	sealed, err := seal.Seal(stored, s.cfg.sessionSecret, s.cfg.sessionMaxAge, s.cfg.now())
	if err != nil {
		return nil, err
	}
	return writeChunked(j, s.cfg.cookieName, sealed, s.attrs(r, s.cfg.sessionMaxAge)), nil
}

// publicSession is the session the app sees. The organization and the claims
// are read from the access token each time rather than stored beside it, so
// they can never disagree with it.
func publicSession(stored *storedSession) *Session {
	claims := claimsFromToken(stored.AccessToken)
	return &Session{
		User:         User(stored.User),
		AccessToken:  stored.AccessToken,
		ExpiresAt:    time.UnixMilli(stored.ExpiresAt),
		SessionID:    stored.SessionID,
		Organization: organizationFromClaims(claims),
		Claims:       claims,
	}
}

func (s *serverMode) expiresAt(tokens *oidc.TokenResponse) int64 {
	ttl := time.Duration(tokens.ExpiresIn) * time.Second
	if tokens.ExpiresIn <= 0 {
		ttl = defaultAccessTTL
	}
	return s.cfg.now().Add(ttl).UnixMilli()
}

func (s *serverMode) route(r *http.Request) http.HandlerFunc {
	route, ok := strings.CutPrefix(r.URL.Path, s.cfg.basePath+"/")
	if !ok {
		return nil
	}
	get, getOrPost := r.Method == http.MethodGet, r.Method == http.MethodGet || r.Method == http.MethodPost
	switch {
	case route == "login" && get:
		return s.signIn
	case route == "callback" && get:
		return s.callback
	case route == "logout" && getOrPost:
		return s.signOut
	case route == SwitchOrganizationRoute && getOrPost:
		return s.switchOrganization
	case route == SignInErrorRoute && get:
		return s.signInError
	}
	// The widgets' frontend API, under this route rather than an auth proxy
	// (pontive-spec 52 §6.1); a flow's start is bound here to an
	// authorization request (§14.2).
	upstreamPath, ok := frontendAPIPath(s.cfg.basePath, r.URL.Path)
	if !ok {
		return nil
	}
	if r.Method == http.MethodPost && flowStartPath.MatchString(upstreamPath) {
		return func(w http.ResponseWriter, r *http.Request) { s.startFlow(w, r, upstreamPath) }
	}
	return func(w http.ResponseWriter, r *http.Request) { s.forwardFrontendAPI(w, r, upstreamPath) }
}

func (s *serverMode) signIn(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	previewCallback := s.usesPreviewCallback(r)
	popup := q.Get("popup") == "1"

	// On a builder preview the response comes back to the window that opened
	// the popup, so a sign-in not started in one starts from a page that opens it.
	if previewCallback && !popup {
		popupURL := resolveOn(publicOrigin(s.cfg, r), s.cfg.basePath+"/login")
		pq := url.Values{}
		for k, v := range q {
			pq[k] = v
		}
		pq.Set("popup", "1")
		popupURL.RawQuery = pq.Encode()
		issuer, _ := url.Parse(s.cfg.issuer)
		writePreviewSignInPage(w, popupURL.String(), urlx.Origin(issuer), s.callbackURL(r))
		return
	}

	returnTo := q.Get("returnTo")
	if !q.Has("returnTo") {
		returnTo = q.Get("next")
	}
	tx := transaction{
		State:           oidc.RandomValue(),
		Verifier:        oidc.RandomValue(),
		Nonce:           oidc.RandomValue(),
		ReturnTo:        safePath(returnTo, s.cfg.afterSignInPath),
		Popup:           popup,
		RedirectURI:     s.redirectURI(r),
		PreviewCallback: previewCallback,
	}

	location, err := s.provider.AuthorizationURL(r.Context(), oidc.AuthParams{
		ClientID:      s.cfg.clientID,
		RedirectURI:   tx.RedirectURI,
		Scopes:        s.cfg.scopes,
		State:         tx.State,
		Nonce:         tx.Nonce,
		CodeChallenge: oidc.PKCEChallenge(tx.Verifier),
		Prompt:        s.cfg.prompt,
		// The organization the app wants this sign-in to start in; the user
		// is never asked to pick one.
		OrganizationID: q.Get("organization_id"),
		// Pre-fills the sign-in page with the address the user is expected to
		// sign in with: an accepted invitation sends its invitee here with it.
		LoginHint: q.Get("login_hint"),
		Resource:  s.cfg.resource,
		// The invitation this sign-in accepts: an invitation's link lands on
		// the app's initiate_login_uri with it, and the issuer carries it on
		// to the sign-in page, whose flow accepts it (pontive-spec 06 D4).
		InviteToken: q.Get("invite_token"),
	})
	if err != nil {
		s.cfg.logger.Warn("[pontive] sign-in could not start", "error", err)
		http.Error(w, "sign-in is unavailable just now", http.StatusBadGateway)
		return
	}
	txCookie, err := s.withSignIn(r, tx)
	if err != nil {
		s.cfg.logger.Error("[pontive] could not seal the sign-in transaction", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	redirect(w, location, txCookie)
}

func (s *serverMode) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	cookies := parseCookies(r.Header.Get("Cookie"))

	// The pending sign-in this callback ends, found by its state, and used
	// once whatever happens next. The others pending in this browser (another
	// tab's, a start begun for another page) stay for their own callbacks. An
	// answer without a state (an issuer's error may leave it out) can only be
	// the browser's one pending sign-in.
	state := q.Get("state")
	pending := s.pendingSignIns(cookies)
	found := -1
	if state != "" {
		for i := range pending {
			if pending[i].State == state {
				found = i
				break
			}
		}
	} else if len(pending) == 1 {
		found = 0
	}
	var tx *transaction
	var setCookies []string
	if found >= 0 {
		t := pending[found]
		tx = &t
		rest := append(append([]transaction(nil), pending[:found]...), pending[found+1:]...)
		txCookie, err := s.transactionCookie(r, rest)
		if err != nil {
			// The others pending are dropped rather than this one kept.
			s.cfg.logger.Error("[pontive] could not seal the sign-in transaction", "error", err)
			txCookie = serializeCookie(s.txCookie, "", s.attrs(r, 0))
		}
		setCookies = append(setCookies, txCookie)
	}
	code := q.Get("code")
	// A sign-in that ran in a popup ends by handing back to its opener, unless
	// it went through the hosted preview callback, which handed back already:
	// this request is the opener's own.
	finish := func(location string) {
		if tx != nil && tx.Popup && !tx.PreviewCallback {
			writePopupResponse(w, location, publicOrigin(s.cfg, r), setCookies)
			return
		}
		redirect(w, location, setCookies...)
	}

	if issuerError := q.Get("error"); issuerError != "" {
		s.cfg.logger.Warn("[pontive] sign-in failed: the authorization server answered an error",
			"error", issuerError, "error_description", q.Get("error_description"))
		finish(s.failedSignIn(r, issuerError, tx))
		return
	}
	if tx == nil || code == "" || state != tx.State {
		s.cfg.logger.Warn("[pontive] sign-in failed: the callback matched no sign-in in progress here " +
			"(it expired, was used, or began in another browser)")
		finish(s.failedSignIn(r, "invalid_state", tx))
		return
	}
	// A response the page forwarded from the hosted preview callback names its
	// issuer (RFC 9207); one naming another is not this sign-in's.
	if tx.PreviewCallback && q.Has("iss") && q.Get("iss") != s.cfg.issuer {
		finish(s.failedSignIn(r, "invalid_issuer", tx))
		return
	}

	stored, err := s.exchange(r.Context(), tx, code, r)
	if err == nil {
		var written []string
		written, err = s.writeStored(cookies, stored, r)
		setCookies = append(setCookies, written...)
	}
	if err != nil {
		s.cfg.logger.Warn("[pontive] sign-in failed", "error", err)
		finish(s.failedSignIn(r, "exchange_failed", tx))
		return
	}
	finish(resolveOn(publicOrigin(s.cfg, r), tx.ReturnTo).String())
}

func (s *serverMode) exchange(ctx context.Context, tx *transaction, code string, r *http.Request) (*storedSession, error) {
	redirectURI := tx.RedirectURI
	if redirectURI == "" {
		redirectURI = s.redirectURI(r)
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("code_verifier", tx.Verifier)
	// Exactly as the authorization request named it.
	form.Set("redirect_uri", redirectURI)
	tokens, err := s.provider.Token(ctx, s.cfg.clientID, s.cfg.clientSecret, form)
	if err != nil {
		return nil, err
	}
	if tokens.IDToken == "" {
		return nil, errors.New("the token response carried no id_token; is the openid scope requested?")
	}
	claims, err := s.provider.VerifyJWT(ctx, tokens.IDToken, s.cfg.clientID, idTokenLeeway, s.cfg.now())
	if err != nil {
		return nil, fmt.Errorf("id_token: %w", err)
	}
	if nonce, _ := claims["nonce"].(string); nonce != tx.Nonce {
		return nil, errors.New("id_token nonce does not match the sign-in request")
	}
	u := userFrom(claims)
	sid, _ := claims["sid"].(string)
	return &storedSession{
		User:         storedUser(u),
		AccessToken:  tokens.AccessToken,
		RefreshToken: tokens.RefreshToken,
		ExpiresAt:    s.expiresAt(tokens),
		SessionID:    sid,
		Embedded:     tx.Embedded,
	}, nil
}

func (s *serverMode) signOut(w http.ResponseWriter, r *http.Request) {
	cookies := parseCookies(r.Header.Get("Cookie"))
	// Read before clearing: the session holds the sid the issuer's logout needs.
	stored := s.readStored(cookies)
	setCookies := clearChunked(cookies, s.cfg.cookieName, s.attrs(r, 0))

	location := resolveOn(publicOrigin(s.cfg, r), s.cfg.afterSignOut).String()
	// Signed in embedded: no browser holds the session at the issuer, and one
	// the browser may hold there for another app is not this one. Revoking the
	// refresh token with the client's credentials ends it (pontive-spec 52
	// §7); the end-session endpoint is not visited.
	if stored != nil && stored.Embedded {
		s.revokeEmbedded(r, stored)
		redirect(w, location, setCookies...)
		return
	}
	sid := ""
	if stored != nil {
		sid = stored.SessionID
	}
	end, err := s.provider.EndSessionURL(r.Context(), s.cfg.clientID, location, sid)
	if err != nil {
		// An unreachable issuer must not stop the local sign-out.
		s.cfg.logger.Warn("[pontive] could not reach the issuer to end its session", "error", err)
	} else if end != "" {
		location = end
	}
	redirect(w, location, setCookies...)
}

// withSignIn is the transaction cookie with tx added in front of the
// sign-ins this browser already has pending.
func (s *serverMode) withSignIn(r *http.Request, tx transaction) (string, error) {
	pending := s.pendingSignIns(parseCookies(r.Header.Get("Cookie")))
	tx.At = s.cfg.now().UnixMilli()
	next := []transaction{tx}
	for _, p := range pending {
		if p.State != tx.State {
			next = append(next, p)
		}
	}
	return s.transactionCookie(r, next)
}

// pendingSignIns are the sign-ins pending in this browser, newest first, none
// older than a transaction's lifetime.
func (s *serverMode) pendingSignIns(cookies *jar) []transaction {
	raw, ok := cookies.get(s.txCookie)
	if !ok || raw == "" {
		return nil
	}
	var sealed struct {
		Pending []json.RawMessage `json:"pending"`
	}
	now := s.cfg.now()
	if !seal.Unseal(raw, s.cfg.sessionSecret, &sealed, now) {
		return nil
	}
	var out []transaction
	for _, entry := range sealed.Pending {
		var tx transaction
		if json.Unmarshal(entry, &tx) != nil || tx.State == "" || now.UnixMilli()-tx.At >= transactionTTL.Milliseconds() {
			continue
		}
		out = append(out, tx)
	}
	return out
}

// transactionCookie is the transaction cookie holding pending, newest first:
// as many as fit, dropping the oldest, the newest always. None, and the
// cookie is cleared.
func (s *serverMode) transactionCookie(r *http.Request, pending []transaction) (string, error) {
	for kept := min(len(pending), pendingSignInsKept); kept > 0; kept-- {
		sealed, err := seal.Seal(pendingSignIns{Pending: pending[:kept]}, s.cfg.sessionSecret, transactionTTL, s.cfg.now())
		if err != nil {
			return "", err
		}
		if kept == 1 || len(sealed)+len(s.txCookie)+1 <= transactionCookieBytes {
			return serializeCookie(s.txCookie, sealed, s.attrs(r, transactionTTL)), nil
		}
	}
	return serializeCookie(s.txCookie, "", s.attrs(r, 0)), nil
}

func (s *serverMode) renewed(stored *storedSession, tokens *oidc.TokenResponse) *storedSession {
	next := *stored
	next.AccessToken = tokens.AccessToken
	// A response without one means rotation is off: the token in hand is still current.
	if tokens.RefreshToken != "" {
		next.RefreshToken = tokens.RefreshToken
	}
	next.ExpiresAt = s.expiresAt(tokens)
	return &next
}

func (s *serverMode) refreshTokens(ctx context.Context, refreshToken, organizationID string) (*oidc.TokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	if organizationID != "" {
		// Switches the session to that organization.
		form.Set("organization_id", organizationID)
	}
	return s.provider.Token(ctx, s.cfg.clientID, s.cfg.clientSecret, form)
}

// switchOrganization moves the session to another organization: a refresh
// that names it. A refusal leaves the session exactly as it was and tells the
// app why on its return path, because a refused switch is not a sign-out.
func (s *serverMode) switchOrganization(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	cookies := parseCookies(r.Header.Get("Cookie"))
	returnTo := safePath(q.Get("returnTo"), s.cfg.afterSignInPath)
	organizationID := q.Get("organization_id")
	back := func(errorCode string) string {
		u := resolveOn(publicOrigin(s.cfg, r), returnTo)
		if errorCode != "" {
			v := u.Query()
			v.Set(OrganizationErrorParam, errorCode)
			u.RawQuery = v.Encode()
		}
		return u.String()
	}

	stored := s.readStored(cookies)
	if stored == nil || stored.RefreshToken == "" {
		if s.cfg.ownSignInPage {
			redirect(w, s.toSignIn(r, ""))
		} else {
			redirect(w, s.loginURL(r, returnTo))
		}
		return
	}
	if organizationID == "" {
		redirect(w, back("invalid_request"))
		return
	}

	// Not through the coordinator: a switch is not interchangeable with a
	// plain refresh another request may be running for the same token. Both
	// spending it at once is what the auth server's reuse grace is for.
	tokens, err := s.refreshTokens(r.Context(), stored.RefreshToken, organizationID)
	if err != nil {
		var te *oidc.TokenEndpointError
		if errors.As(err, &te) && te.Code == "invalid_request" {
			redirect(w, back("not_a_member"))
			return
		}
		s.cfg.logger.Warn("[pontive] organization switch failed", "error", err)
		redirect(w, back("switch_failed"))
		return
	}
	setCookies, err := s.writeStored(cookies, s.renewed(stored, tokens), r)
	if err != nil {
		s.cfg.logger.Error("[pontive] could not seal the session", "error", err)
		redirect(w, back("switch_failed"))
		return
	}
	redirect(w, back(""), setCookies...)
}

// refreshStored spends the refresh token once and returns the refreshed
// session, or nil when the issuer refused it for good. Anything transient is
// an error instead, so the coordinator does not hand a passing failure to
// other requests.
func (s *serverMode) refreshStored(ctx context.Context, stored *storedSession) (*storedSession, error) {
	tokens, err := s.refreshTokens(ctx, stored.RefreshToken, "")
	if err != nil {
		var te *oidc.TokenEndpointError
		if errors.As(err, &te) && te.Status >= 400 && te.Status < 500 {
			s.cfg.logger.Warn("[pontive] refresh refused; signing out", "error", err)
			return nil, nil
		}
		return nil, err
	}
	return s.renewed(stored, tokens), nil
}

func (s *serverMode) session(_ context.Context, cookieHeader string) *Session {
	stored := s.readStored(parseCookies(cookieHeader))
	if stored == nil {
		return nil
	}
	if s.cfg.now().UnixMilli() >= stored.ExpiresAt {
		s.cfg.logger.Warn("[pontive] the session's access token has expired and GetSession cannot refresh it. " +
			"Run the SDK's Middleware on this path so it refreshes before the request is handled.")
		return nil
	}
	return publicSession(stored)
}

func (s *serverMode) refresh(r *http.Request) (RefreshOutcome, error) {
	header := r.Header.Get("Cookie")
	cookies := parseCookies(header)
	unchanged := func(session *Session) RefreshOutcome {
		return RefreshOutcome{Session: session, CookieHeader: header}
	}
	now := s.cfg.now().UnixMilli()
	liveOrNil := func(stored *storedSession) *Session {
		if now < stored.ExpiresAt {
			return publicSession(stored)
		}
		return nil
	}

	stored := s.readStored(cookies)
	if stored == nil {
		return unchanged(nil), nil
	}
	// The SDK's own routes manage the session themselves. Refreshing ahead of
	// them only spends a refresh token that sign-out is about to discard.
	if strings.HasPrefix(r.URL.Path, s.cfg.basePath+"/") {
		return unchanged(liveOrNil(stored)), nil
	}
	if now < stored.ExpiresAt-s.cfg.refreshSkew.Milliseconds() {
		return unchanged(publicSession(stored)), nil
	}

	signOutNow := func() RefreshOutcome {
		setCookies := clearChunked(cookies, s.cfg.cookieName, s.attrs(r, 0))
		return RefreshOutcome{SetCookies: setCookies, CookieHeader: cookies.header()}
	}
	if stored.RefreshToken == "" {
		return signOutNow(), nil
	}

	refreshed, err := s.coordinator.run(r.Context(), stored.RefreshToken, func(ctx context.Context) (*storedSession, error) {
		return s.refreshStored(ctx, stored)
	})
	if err != nil {
		// Transient: keep the session and let the next request try again. The
		// token may still have a few seconds of the skew left.
		s.cfg.logger.Warn("[pontive] refresh failed, will retry", "error", err)
		return unchanged(liveOrNil(stored)), nil
	}
	if refreshed == nil {
		return signOutNow(), nil
	}
	setCookies, err := s.writeStored(cookies, refreshed, r)
	if err != nil {
		return unchanged(liveOrNil(stored)), err
	}
	return RefreshOutcome{Session: publicSession(refreshed), SetCookies: setCookies, CookieHeader: cookies.header()}, nil
}

// --- shared helpers ----------------------------------------------------------

// publicOrigin is the app's public origin: BaseURL, else the forwarded
// headers, else the request.
func publicOrigin(cfg *resolved, r *http.Request) string {
	if cfg.baseURL != "" {
		return cfg.baseURL
	}
	host := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0])
	if host == "" {
		host = strings.TrimSpace(r.Host)
	}
	proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
	if proto == "" {
		proto = "http"
		if r.TLS != nil {
			proto = "https"
		}
	}
	if host != "" {
		if u, ok := urlx.ParseAbsolute(proto + "://" + host); ok && u.Path == "" && u.RawQuery == "" && u.User == nil {
			return urlx.Origin(u)
		}
	}
	return "http://localhost"
}

// resolveOn resolves a same-origin path (or an absolute URL) against origin.
func resolveOn(origin, ref string) *url.URL {
	base, _ := url.Parse(origin)
	u, err := base.Parse(ref)
	if err != nil {
		return base
	}
	return u
}

func redirect(w http.ResponseWriter, location string, setCookies ...string) {
	h := w.Header()
	for _, c := range setCookies {
		h.Add("Set-Cookie", c)
	}
	h.Set("Location", location)
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusFound)
}
