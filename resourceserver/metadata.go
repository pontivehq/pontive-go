package resourceserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/approval"
	"github.com/pontivehq/pontive-go/internal/flight"
	"github.com/pontivehq/pontive-go/internal/urlx"
)

// cached is a value fetched on first use and kept for ttl. A failed refresh
// keeps the last good value, logged; with none, the failure is returned. One
// fetch at a time.
type cached[T any] struct {
	ttl    time.Duration
	what   string
	logger *slog.Logger
	now    func() time.Time
	load   func(context.Context) (T, error)

	mu    sync.Mutex
	value T
	at    time.Time
	has   bool
	calls flight.Group[struct{}, T]
}

func newCached[T any](ttl time.Duration, what string, logger *slog.Logger, now func() time.Time, load func(context.Context) (T, error)) *cached[T] {
	return &cached[T]{ttl: ttl, what: what, logger: logger, now: now, load: load}
}

func (c *cached[T]) Last() (T, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.value, c.has
}

func (c *cached[T]) Get(ctx context.Context) (T, error) {
	c.mu.Lock()
	if c.has && c.now().Sub(c.at) < c.ttl {
		v := c.value
		c.mu.Unlock()
		return v, nil
	}
	c.mu.Unlock()

	return c.calls.Do(ctx, struct{}{}, func(ctx context.Context) (T, error) {
		v, err := c.load(ctx)
		c.mu.Lock()
		defer c.mu.Unlock()
		if err != nil {
			if c.has {
				c.logger.Warn(warnPrefix+c.what+" refresh failed; serving the cached copy", "error", err)
				return c.value, nil
			}
			return v, err
		}
		c.value, c.at, c.has = v, c.now(), true
		return v, nil
	})
}

// --- metadata ----------------------------------------------------------------

func (rs *ResourceServer) localMetadata() *ProtectedResourceMetadata {
	m := &ProtectedResourceMetadata{
		Resource:               rs.resource,
		AuthorizationServers:   slices.Clone(rs.issuers),
		BearerMethodsSupported: []string{"header"},
		ResourceName:           rs.cfg.ResourceName,
		ResourceDocumentation:  rs.cfg.ResourceDocumentation,
		LogoURI:                rs.cfg.LogoURI,
	}
	if len(rs.configuredScopes) > 0 {
		m.ScopesSupported = slices.Clone(rs.configuredScopes)
	}
	return m
}

// Metadata is the protected resource metadata document: built from the
// configuration, or read from Pontive when MetadataFetch is set.
func (rs *ResourceServer) Metadata(ctx context.Context) (*ProtectedResourceMetadata, error) {
	if rs.location == nil {
		return nil, fmt.Errorf("resourceserver: no metadata for %s, which is not an http(s) URL", rs.resource)
	}
	if rs.fetchedMeta == nil {
		return rs.localMetadata(), nil
	}
	return rs.fetchedMeta.Get(ctx)
}

func (rs *ResourceServer) managementGet(ctx context.Context, path string, out any) error {
	token, err := rs.tokens.Token(ctx)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rs.managementAPI+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", pontive.UserAgent)
	res, err := rs.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %d", path, res.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(res.Body, maxMetadataBytes)).Decode(out)
}

func (rs *ResourceServer) fetchMetadata(ctx context.Context) (*ProtectedResourceMetadata, error) {
	var doc ProtectedResourceMetadata
	path := "/v1/apis/" + url.PathEscape(rs.cfg.MetadataFetch.APIID) + "/resource-metadata"
	if err := rs.managementGet(ctx, path, &doc); err != nil {
		return nil, fmt.Errorf("resource metadata fetch failed: %w", err)
	}
	// The metadata must describe the resource whose tokens this server accepts.
	if doc.Resource != rs.resource {
		return nil, fmt.Errorf("resource metadata names %s, but this server accepts tokens for %s", doc.Resource, rs.resource)
	}
	// Every issuer this server accepts is an authorization server for it.
	for _, iss := range rs.issuers {
		if !slices.Contains(doc.AuthorizationServers, iss) {
			doc.AuthorizationServers = append(doc.AuthorizationServers, iss)
		}
	}
	doc.BearerMethodsSupported = []string{"header"}
	return &doc, nil
}

func (rs *ResourceServer) fetchASMetadata(ctx context.Context) ([]byte, error) {
	// RFC 8414's document, or the OIDC discovery document, which is a superset.
	for _, path := range []string{asPath, "/.well-known/openid-configuration"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rs.issuers[0]+path, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", pontive.UserAgent)
		res, err := rs.client.Do(req)
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(io.LimitReader(res.Body, maxMetadataBytes))
		_ = res.Body.Close()
		if err != nil {
			return nil, err
		}
		if res.StatusCode == http.StatusOK {
			return body, nil
		}
	}
	return nil, fmt.Errorf("no authorization server metadata at %s", rs.issuers[0])
}

// --- well-known routes -------------------------------------------------------

func setCORS(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	allow := r.Header.Get("Access-Control-Request-Headers")
	if allow == "" {
		allow = "*"
	}
	h.Set("Access-Control-Allow-Headers", allow)
	h.Set("Access-Control-Max-Age", "86400")
}

func route(get func(http.ResponseWriter, *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			get(w, r)
		case http.MethodOptions:
			setCORS(w, r)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.Header().Set("Allow", "GET, OPTIONS")
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}
}

// MetadataHandler serves the protected resource metadata (GET, and OPTIONS for
// CORS preflight), whatever path it is mounted at. 404 for an identifier that
// is not an http(s) URL.
func (rs *ResourceServer) MetadataHandler() http.Handler {
	return route(func(w http.ResponseWriter, r *http.Request) {
		if rs.location == nil {
			http.NotFound(w, r)
			return
		}
		m, err := rs.Metadata(r.Context())
		setCORS(w, r)
		if err != nil {
			rs.logger.Warn(warnPrefix+"resource metadata unavailable", "error", err)
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "temporarily_unavailable"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "max-age=300")
		_ = json.NewEncoder(w).Encode(m)
	})
}

// AuthorizationServerMetadataHandler serves the first issuer's authorization
// server metadata, proxied, when AuthorizationServerMetadataProxy is on; 404
// otherwise.
func (rs *ResourceServer) AuthorizationServerMetadataHandler() http.Handler {
	h := route(func(w http.ResponseWriter, r *http.Request) {
		body, err := rs.asMetadata.Get(r.Context())
		setCORS(w, r)
		if err != nil {
			rs.logger.Warn(warnPrefix+"authorization server metadata unavailable", "error", err)
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "temporarily_unavailable"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "max-age=300")
		_, _ = w.Write(body)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !rs.cfg.AuthorizationServerMetadataProxy {
			http.NotFound(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// WellKnown serves the well-known routes this server owns (both metadata
// paths, and the authorization server metadata proxy when on) and passes every
// other request to next. A nil next answers 404.
//
//	http.ListenAndServe(addr, rs.WellKnown(mux))
func (rs *ResourceServer) WellKnown(next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	metadata := rs.MetadataHandler()
	as := rs.AuthorizationServerMetadataHandler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := urlx.TrimSlash(r.URL.Path)
		switch {
		case rs.location != nil && slices.Contains(rs.location.paths, path):
			metadata.ServeHTTP(w, r)
		case rs.cfg.AuthorizationServerMetadataProxy && path == asPath:
			as.ServeHTTP(w, r)
		default:
			next.ServeHTTP(w, r)
		}
	})
}

// --- middleware --------------------------------------------------------------

// RequireBearer is net/http middleware that verifies the request's bearer
// token, and that it holds everything opts require, before next runs. next
// finds the principal with PrincipalFrom. A refusal is answered here: 401 or
// 403 with the WWW-Authenticate challenge OAuth and MCP clients follow, or 503
// when the issuer's keys cannot be fetched.
//
// A required permission held only with a person's approval
// (approval_permissions) is checked with Pontive as the route runs: allowed
// once approved, else 403 {"error": {"code": "approval_required",
// "approval_request_id", "approval_url", "retry_after"}} (pontive-spec 51
// §7.2), which the caller retries after the person approved.
//
// It works wherever func(http.Handler) http.Handler does: net/http, chi's
// r.Use and r.With, echo.WrapMiddleware.
func (rs *ResourceServer) RequireBearer(opts ...BearerOptions) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, err := rs.Verify(r, opts...)
			if err != nil {
				rs.writeError(w, r, err)
				return
			}
			next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), p)))
		})
	}
}

// writeError answers a refusal, or a failure that is not one.
func (rs *ResourceServer) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var be *BearerError
	if errors.As(err, &be) {
		be.WriteResponse(w)
		return
	}
	var ae *approval.RequiredError
	if errors.As(err, &ae) {
		ae.WriteResponse(w)
		return
	}
	if r.Context().Err() == nil {
		rs.logger.Warn(warnPrefix+"could not verify a bearer token", "error", err)
	}
	writeJSON(w, http.StatusServiceUnavailable, map[string]string{
		"error":             "temporarily_unavailable",
		"error_description": "the token could not be checked just now",
	})
}
