package decisions

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/pontivehq/pontive-go/approval"
)

// IdempotencyKeyArgument is the argument a paid MCP tool call carries its
// idempotency key in, read by default as the call's transaction id when the
// tool's map gives none (pontive-spec 56 §6.2, 58 §12 finding 3). Declare
// it in a paid tool's input schema, as a string, so a client can repeat a
// call it lost the answer to without paying twice.
const IdempotencyKeyArgument = "idempotency_key"

// ErrNoRoutePattern is a request [RouteCall] cannot name the call of: it
// was not routed by an http.ServeMux pattern, so the route's path template
// is unknown. Set the request's Call in the middleware's build instead.
var ErrNoRoutePattern = errors.New("decisions: the request matched no http.ServeMux pattern, so its route's path template is unknown; set Call")

// Call is the call a decision pays for, whose digest every decision sends
// as call_digest (pontive-spec 56 §5.1): a replay of a transaction id must
// be the same call, or billing refuses it idempotency_key_reused, and it
// replays a call at most 3 times within 24 hours, then
// idempotency_key_exhausted (56 §5.5).
//
// The digest is "sha256:" and the lowercase hex SHA-256 of the RFC 8785
// canonical JSON of {"call": Name, "arguments": Arguments}, canonicalized
// as an approval's details digest is (pontive-spec 51 §6.2; approval.Digest).
// Every Pontive server SDK and Pontive Tollgate digest the same call to the
// same value; decisions/testdata/call-digest-vectors.json holds the shared
// vectors.
type Call struct {
	// Name is a tool's name, "pay_invoice"; or a route's method, in
	// uppercase, a space and its path template from the server's root with
	// each path parameter written {name}: "POST /v1/invoices/{id}/pay", as
	// an http.ServeMux pattern writes it ([RouteCall]). Required.
	Name string
	// Arguments are a tool's arguments, as sent, or a route's details: by
	// default its path parameters and query, [RouteArguments]. They are
	// marshaled with encoding/json first; a json.RawMessage is digested as
	// it was received. nil and JSON null digest as {}.
	Arguments any
}

// Digest is the call's call_digest.
func (c Call) Digest() (string, error) {
	if c.Name == "" {
		return "", fmt.Errorf("%w: Call.Name is required: the tool's name, or the route's method and path template", ErrInvalidRequest)
	}
	args, err := json.Marshal(c.Arguments)
	if err != nil {
		return "", fmt.Errorf("%w: Call.Arguments do not marshal to JSON: %w", ErrInvalidRequest, err)
	}
	if t := bytes.TrimSpace(args); len(t) == 0 || bytes.Equal(t, []byte("null")) {
		args = []byte("{}")
	}
	name, err := json.Marshal(c.Name)
	if err != nil {
		return "", fmt.Errorf("%w: Call.Name: %w", ErrInvalidRequest, err)
	}
	doc := make([]byte, 0, len(name)+len(args)+24)
	doc = append(append(append(append(doc, `{"call":`...), name...), `,"arguments":`...), args...)
	doc = append(doc, '}')
	digest, err := approval.DigestJSON(doc)
	if err != nil {
		// A member named twice, say: arguments read two ways must not bind
		// one replay.
		return "", fmt.Errorf("%w: the call to %s cannot be digested: %w", ErrInvalidRequest, c.Name, err)
	}
	return digest, nil
}

// RouteCall is the call an HTTP request makes, by its route: its Name the
// request's method in uppercase and the path template of the http.ServeMux
// pattern it matched, "POST /v1/invoices/{id}/pay", and its Arguments
// [RouteArguments]. The pattern's host is left out, a {name...} wildcard is
// written {name}, and {$} is dropped, so the template is the one OpenAPI
// and Pontive Tollgate's map write. A request no pattern matched is
// ErrNoRoutePattern; a query that does not decode is ErrInvalidRequest.
// ConsumeMiddleware and HoldMiddleware send it when the build sets no Call.
func RouteCall(r *http.Request) (Call, error) {
	return routeCallOf(r, Call{})
}

// RouteCallFor is the call of a route named by its parts, for a server that
// matched the route itself rather than by an http.ServeMux pattern, such as
// a gateway reading its own map: the Call RouteCall gives a request routed
// to the same route, and so the same digest. method is the request's,
// written in uppercase. template is the route's path template from the
// server's root, "/v1/invoices/{id}/pay", in which a {name...} wildcard is
// written {name} and {$} is dropped, as RouteCall writes a pattern's.
// params are the values of its path parameters, each decoded, and no
// other. rawQuery is the request's query as sent, without the '?', decoded
// as [RouteArguments] decodes one.
//
// A query that does not decode is ErrInvalidRequest, the caller's to fix.
// No method, a template that does not start with '/', and params that do
// not name the template's path parameters exactly are the server's, and
// are not ErrInvalidRequest.
func RouteCallFor(method, template string, params map[string]string, rawQuery string) (Call, error) {
	if method == "" {
		return Call{}, errors.New("decisions: RouteCallFor needs the request's method")
	}
	if !strings.HasPrefix(template, "/") {
		return Call{}, fmt.Errorf("decisions: the route template %q does not start with /", template)
	}
	template, names := pathTemplate(template)
	path := make(map[string]string, len(names))
	for _, n := range names {
		v, ok := params[n]
		if !ok {
			return Call{}, fmt.Errorf("decisions: the route template's path parameter {%s} has no value", n)
		}
		path[n] = v
	}
	for n := range params {
		if _, ok := path[n]; !ok {
			return Call{}, fmt.Errorf("decisions: the path parameter %q is not one of the route template's", n)
		}
	}
	args, err := routeArguments(path, rawQuery)
	if err != nil {
		return Call{}, err
	}
	return Call{Name: strings.ToUpper(method) + " " + template, Arguments: args}, nil
}

// RouteArguments are a route's details as a call digests them by default:
// {"path": {name: value}, "query": {name: [values]}}, each path parameter
// of the pattern the request matched decoded, and the query decoded as
// application/x-www-form-urlencoded, each name's values in the order they
// came; both members are there, {} when empty. Add what binds the call
// besides, such as its body, by digesting a Call of your own.
func RouteArguments(r *http.Request) (map[string]any, error) {
	_, names, _ := routeTemplate(r.Pattern)
	path := make(map[string]string, len(names))
	for _, n := range names {
		path[n] = r.PathValue(n)
	}
	rawQuery := ""
	if r.URL != nil {
		rawQuery = r.URL.RawQuery
	}
	return routeArguments(path, rawQuery)
}

// routeArguments are RouteArguments of a route's decoded path parameters
// and its query as sent.
func routeArguments(path map[string]string, rawQuery string) (map[string]any, error) {
	query := map[string][]string{}
	if rawQuery != "" {
		q, err := url.ParseQuery(rawQuery)
		if err != nil {
			return nil, fmt.Errorf("%w: the query does not decode: %w", ErrInvalidRequest, err)
		}
		query = q
	}
	return map[string]any{"path": path, "query": query}, nil
}

// routeTemplate is an http.ServeMux pattern's path template, "[METHOD
// ][HOST]/[PATH]" without its method and host, each wildcard written
// {name} and {$} dropped, and its wildcards' names; false for no pattern.
func routeTemplate(pattern string) (template string, names []string, ok bool) {
	rest := strings.TrimSpace(pattern)
	if i := strings.IndexAny(rest, " \t"); i >= 0 {
		rest = strings.TrimLeft(rest[i:], " \t")
	}
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		return "", nil, false
	}
	template, names = pathTemplate(rest[slash:])
	return template, names, true
}

// pathTemplate is a path from the server's root with each wildcard written
// {name} and {$} dropped, and its wildcards' names.
func pathTemplate(rest string) (template string, names []string) {
	var b strings.Builder
	for rest != "" {
		open := strings.IndexByte(rest, '{')
		if open < 0 {
			b.WriteString(rest)
			break
		}
		closing := strings.IndexByte(rest[open:], '}')
		if closing < 0 {
			b.WriteString(rest)
			break
		}
		b.WriteString(rest[:open])
		name := strings.TrimSuffix(rest[open+1:open+closing], "...")
		if name != "$" {
			b.WriteString("{" + name + "}")
			names = append(names, name)
		}
		rest = rest[open+closing+1:]
	}
	return b.String(), names
}

// ToolTransactionID is a paid MCP tool call's transaction id, in the order
// pontive-spec 56 §6.2 and 58 D7 decide: mapped, the one the tool's map
// gives, when it is not empty; else the call's idempotency_key argument
// ([IdempotencyKeyArgument]) when it is a string that is not empty, any
// other value read as none; else [SessionTransactionID], from the MCP
// session id and the JSON-RPC request id, stable across the transport's
// retries of one call. A stateless server, as MCP 2026-07-28 is served,
// has no session id, so a call with neither of the first two is
// ErrTransactionIDRequired, and is not run. Arguments that do not decode,
// or name the argument twice, are ErrInvalidRequest.
func ToolTransactionID(mapped string, arguments json.RawMessage, sessionID string, requestID json.RawMessage) (string, error) {
	if mapped != "" {
		return mapped, nil
	}
	key, err := idempotencyKey(arguments)
	if err != nil || key != "" {
		return key, err
	}
	txn, err := SessionTransactionID(sessionID, requestID)
	if errors.Is(err, ErrTransactionIDRequired) {
		return "", fmt.Errorf("%w: the tool's map gives none, the call has no %s argument, and there is no MCP session id and JSON-RPC request id", ErrTransactionIDRequired, IdempotencyKeyArgument)
	}
	return txn, err
}

// SessionTransactionID is a paid MCP tool call's transaction id when
// neither the tool's map nor the call's idempotency_key argument gives one
// (pontive-spec 56 §6.2, 58 D7): "{h}:{id}", h the first 32 lowercase hex
// characters of the SHA-256 of the MCP session id's bytes, and id the
// JSON-RPC request id, a string's value or a number as sent. MCP bounds no
// session id, agentgateway's run to 228 characters, and a transaction id
// holds at most 128, so the session id is hashed whatever its length. The
// same call on the same session is the same id on every retry, in every
// Pontive SDK and in Tollgate.
//
// No session id, as on a stateless server, or no request id, or a null
// one, is ErrTransactionIDRequired; a string request id that does not
// decode is ErrInvalidRequest.
func SessionTransactionID(sessionID string, requestID json.RawMessage) (string, error) {
	id := bytes.TrimSpace(requestID)
	if sessionID == "" {
		return "", fmt.Errorf("%w: there is no MCP session id", ErrTransactionIDRequired)
	}
	if len(id) == 0 || bytes.Equal(id, []byte("null")) {
		return "", fmt.Errorf("%w: the call has no JSON-RPC request id", ErrTransactionIDRequired)
	}
	sum := sha256.Sum256([]byte(sessionID))
	h := hex.EncodeToString(sum[:16])
	if id[0] == '"' {
		var s string
		if err := json.Unmarshal(id, &s); err != nil {
			return "", fmt.Errorf("%w: the JSON-RPC id %s does not decode", ErrInvalidRequest, id)
		}
		return h + ":" + s, nil
	}
	return h + ":" + string(id), nil
}

// idempotencyKey is the arguments' idempotency_key when it is a string
// that is not empty; "" otherwise. Arguments that do not decode, or name it
// twice, are ErrInvalidRequest.
func idempotencyKey(arguments json.RawMessage) (string, error) {
	raw := bytes.TrimSpace(arguments)
	if len(raw) == 0 || raw[0] != '{' {
		return "", nil
	}
	malformed := func(err error) (string, error) {
		return "", fmt.Errorf("%w: the arguments do not decode: %w", ErrInvalidRequest, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if _, err := dec.Token(); err != nil {
		return malformed(err)
	}
	var key json.RawMessage
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return malformed(err)
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return malformed(err)
		}
		if name, _ := tok.(string); name == IdempotencyKeyArgument {
			if key != nil {
				return "", fmt.Errorf("%w: the arguments name %s twice", ErrInvalidRequest, IdempotencyKeyArgument)
			}
			key = value
		}
	}
	if len(key) == 0 || key[0] != '"' {
		return "", nil
	}
	var s string
	if err := json.Unmarshal(key, &s); err != nil {
		return malformed(err)
	}
	return s, nil
}
