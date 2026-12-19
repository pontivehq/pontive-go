package serverauth

import (
	"bytes"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/pontivehq/pontive-go/internal/oidc"
)

// The widgets' frontend API through the SDK's own route (pontive-spec 52
// §6.1): {BasePath}/v1/frontend/… is forwarded to the issuer's /v1/frontend/….
//
// A confidential app's widgets call the frontend API through the route it
// already serves for sign-in, callback and sign-out, so the app mounts no auth
// proxy. Same-origin, so the flow cookie the auth server sets is first-party
// here, and the page needs no CORS.
//
// The header rules are @pontive/server's (proxy-headers.ts): the issuer's
// Host, the client's address chain passed on, Set-Cookie passed back
// untouched, no redirect followed. Two differences from an auth proxy. The
// app's own cookies, its sealed session and its sign-in transactions, are not
// sent to the auth server, which has no use for them. And the app vouches for
// its user's address with its credentials, so the auth server's brute-force
// protection, audit log and sessions see the user rather than this server,
// every user of which would otherwise share its one outbound address
// (pontive-spec 52 §14.4).

const (
	frontendAPIPrefix = "/v1/frontend"

	// clientIPHeader and forwarderAuthorizationHeader are where the server
	// vouches for its user to the auth server: the user's address, and the
	// app's credentials that make the auth server believe it.
	clientIPHeader               = "X-Pontive-Client-Ip"
	forwarderAuthorizationHeader = "X-Pontive-Forwarder-Authorization"
)

// hopByHop are the headers that describe the connection rather than the
// message (RFC 9110 §7.6.1): they belong to the hop they arrived on.
var hopByHop = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

// vouchingHeaders are never taken from the browser: a page must not name its
// own address, or pass on a credential it came by. Whatever arrives under
// these names is dropped before the forwarder adds its own.
var vouchingHeaders = []string{clientIPHeader, "X-Pontive-Client-User-Agent", forwarderAuthorizationHeader}

// flowStartPath is a flow's start, the one frontend API call the SDK answers
// itself rather than only forwarding (pontive-spec 52 §14.2).
var flowStartPath = regexp.MustCompile(`^/v1/frontend/authflows/[^/]+/start$`)

// frontendAPIPath is the issuer's path for a request to
// {basePath}/v1/frontend/…, its dot segments resolved first, or false for any
// other path: a path that climbs out of the frontend API reaches nothing else
// on the auth server.
func frontendAPIPath(basePath, requestPath string) (string, bool) {
	cleaned := path.Clean("/" + requestPath)
	if strings.HasSuffix(requestPath, "/") && cleaned != "/" {
		cleaned += "/"
	}
	rest, ok := strings.CutPrefix(cleaned, basePath)
	if !ok || !isUnder(rest, frontendAPIPrefix) {
		return "", false
	}
	return rest, true
}

func isUnder(p, prefix string) bool {
	return p == prefix || strings.HasPrefix(p, prefix+"/")
}

// forwardingClient is the configured client as the forwarder uses it: it
// follows no redirect, which is the browser's to follow, and keeps no cookie
// jar, since the cookies are the browser's.
func forwardingClient(client *http.Client) *http.Client {
	c := *client
	c.Jar = nil
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// forwardFrontendAPI forwards a request to the issuer's upstreamPath and
// answers what it answered.
func (s *serverMode) forwardFrontendAPI(w http.ResponseWriter, r *http.Request, upstreamPath string) {
	res, err := s.forward(r, upstreamPath, nil)
	if err != nil {
		s.badGateway(w, err)
		return
	}
	defer func() { _ = res.Body.Close() }()
	writeDownstream(w, res)
	_, _ = io.Copy(w, res.Body)
}

func (s *serverMode) badGateway(w http.ResponseWriter, err error) {
	s.cfg.logger.Warn("[pontive] could not reach the auth server", "origin", s.issuerOrigin.String(), "error", err)
	http.Error(w, "Bad Gateway", http.StatusBadGateway)
}

// forward sends r on to the issuer's upstreamPath by the forwarder's rules,
// with body in place of the request's when it is not nil.
func (s *serverMode) forward(r *http.Request, upstreamPath string, body []byte) (*http.Response, error) {
	target := url.URL{Scheme: s.issuerOrigin.Scheme, Host: s.issuerOrigin.Host, Path: upstreamPath, RawQuery: r.URL.RawQuery}
	var reqBody io.Reader
	switch {
	case body != nil:
		reqBody = bytes.NewReader(body)
	case r.Method != http.MethodGet && r.Method != http.MethodHead:
		reqBody = r.Body
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), reqBody)
	if err != nil {
		return nil, err
	}
	if body == nil && reqBody != nil && r.ContentLength > 0 {
		req.ContentLength = r.ContentLength
	}
	req.Header = s.upstreamHeader(r)
	// The issuer's origin, never the request's; only the path under
	// /v1/frontend and the query are the browser's.
	return s.forwarder.Do(req) //nolint:gosec // G704: the host is the configured issuer's
}

// upstreamHeader is the headers to send upstream, given the ones that arrived.
func (s *serverMode) upstreamHeader(r *http.Request) http.Header {
	h := r.Header.Clone()
	if h == nil {
		h = http.Header{}
	}
	for _, name := range hopByHop {
		h.Del(name)
	}
	for _, name := range vouchingHeaders {
		h.Del(name)
	}
	// The auth server resolves which instance it answers as from Host: the
	// app's own would reach it as no such instance. Set from the URL instead.
	h.Del("Host")
	// Recomputed from the body that is actually sent.
	h.Del("Content-Length")
	// Left to the transport, which asks for gzip and hands back the body
	// decoded: requesting an encoding here would hand the browser a decoded
	// body labelled as encoded.
	h.Del("Accept-Encoding")

	// The scheme the browser used, the only one that matters to a cookie: the
	// auth server mints an https issuer without it, and every __Host- cookie
	// is dropped on a local http origin.
	if len(h.Values("X-Forwarded-Proto")) == 0 {
		proto := "http"
		if r.TLS != nil {
			proto = "https"
		}
		h.Set("X-Forwarded-Proto", proto)
	}
	// Where the browser thinks it is, which makes a forwarded request
	// identifiable in a log.
	if len(h.Values("X-Forwarded-Host")) == 0 && r.Host != "" {
		h.Set("X-Forwarded-Host", r.Host)
	}
	// Passed through rather than replaced: this server's immediate peer is
	// the app's own proxy, and the auth server's limits and audit log would
	// see one address for every user.
	if chain := forwardedFor(r.Header); chain != "" {
		h.Set("X-Forwarded-For", chain)
	} else {
		h.Del("X-Forwarded-For")
	}

	if address := clientAddress(r.Header, s.cfg.proxyHops); address != "" {
		h.Set(clientIPHeader, address)
		h.Set(forwarderAuthorizationHeader, oidc.BasicCredentials(s.cfg.clientID, s.cfg.clientSecret))
	}
	if cookie := s.withoutOwnCookies(strings.Join(r.Header.Values("Cookie"), "; ")); cookie != "" {
		h.Set("Cookie", cookie)
	} else {
		h.Del("Cookie")
	}
	return h
}

// ownCookie is whether name is one of the SDK's own cookies: the session's,
// its chunks', and the sign-in transactions'.
func (s *serverMode) ownCookie(name string) bool {
	return name == s.cfg.cookieName || name == s.txCookie || strings.HasPrefix(name, s.cfg.cookieName+".")
}

// withoutOwnCookies is a Cookie header without the SDK's own cookies, every
// other pair kept as the browser sent it, same-named ones included.
func (s *serverMode) withoutOwnCookies(header string) string {
	var kept []string
	for _, pair := range strings.Split(header, ";") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		name, _, _ := strings.Cut(pair, "=")
		if !s.ownCookie(strings.TrimSpace(name)) {
			kept = append(kept, pair)
		}
	}
	return strings.Join(kept, "; ")
}

// forwardedFor is the client's address chain as it arrived, or X-Real-IP
// without one. Where nothing set either, there is nothing honest to put.
func forwardedFor(h http.Header) string {
	if chain := strings.Join(h.Values("X-Forwarded-For"), ", "); chain != "" {
		return chain
	}
	return h.Get("X-Real-Ip")
}

// clientAddress is the user's address as the proxies in front of this server
// recorded it, read as the auth server reads its own: the X-Forwarded-For
// entry hops places from the end. Each proxy appends the address it accepted
// the connection from, and anything before those entries is what the client
// sent, so trusting an earlier one would let a client choose its address.
// With fewer entries than hops, the first: the furthest any proxy saw.
// Without the header, X-Real-IP. Empty when neither holds an address.
func clientAddress(h http.Header, hops int) string {
	var chain []string
	for _, value := range h.Values("X-Forwarded-For") {
		for _, entry := range strings.Split(value, ",") {
			if entry = strings.TrimSpace(entry); entry != "" {
				chain = append(chain, entry)
			}
		}
	}
	if len(chain) > 0 {
		return ipAddress(chain[max(len(chain)-hops, 0)])
	}
	return ipAddress(h.Get("X-Real-Ip"))
}

var (
	ipv4         = regexp.MustCompile(`^\d{1,3}(?:\.\d{1,3}){3}$`)
	ipv4WithPort = regexp.MustCompile(`^\d{1,3}(?:\.\d{1,3}){3}:\d+$`)
	bracketedV6  = regexp.MustCompile(`^\[([^\]]+)\](?::\d+)?$`)
)

// ipAddress is value as an address, without the port a proxy may write
// (1.2.3.4:5678, [2001:db8::1]:443), or empty when it is not one. The auth
// server parses it again; this only keeps the forwarder from vouching for
// nonsense. As @pontive/server reads it, so both SDKs vouch for the same
// addresses.
func ipAddress(value string) string {
	address := strings.TrimSpace(value)
	if m := bracketedV6.FindStringSubmatch(address); m != nil {
		address = m[1]
	} else if ipv4WithPort.MatchString(address) {
		address = address[:strings.LastIndex(address, ":")]
	}
	if ipv4.MatchString(address) {
		for _, octet := range strings.Split(address, ".") {
			if n, _ := strconv.Atoi(octet); n > 255 {
				return ""
			}
		}
		return address
	}
	if !strings.Contains(address, ":") {
		return ""
	}
	// A zone (fe80::1%eth0) is no user's address.
	if ip, err := netip.ParseAddr(address); err != nil || !ip.Is6() || ip.Zone() != "" {
		return ""
	}
	return address
}

// writeDownstream writes the headers the issuer answered with and its
// status. Each Set-Cookie is copied on its own and untouched: the auth server
// wrote it host-only, which is this origin to the browser, and a fold into
// one comma-joined value would break any cookie with an Expires date.
func writeDownstream(w http.ResponseWriter, res *http.Response, extraCookies ...string) {
	h := w.Header()
	for name, values := range res.Header {
		if name == "Set-Cookie" {
			continue
		}
		h[name] = append([]string(nil), values...)
	}
	for _, name := range hopByHop {
		h.Del(name)
	}
	// The body handed on has already been decoded.
	h.Del("Content-Encoding")
	h.Del("Content-Length")
	for _, cookie := range res.Header.Values("Set-Cookie") {
		h.Add("Set-Cookie", cookie)
	}
	for _, cookie := range extraCookies {
		h.Add("Set-Cookie", cookie)
	}
	w.WriteHeader(res.StatusCode)
}
