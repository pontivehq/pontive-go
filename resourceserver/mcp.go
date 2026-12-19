package resourceserver

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/approval"
	"github.com/pontivehq/pontive-go/internal/respond"
)

// An MCP request body, read from bytes as an MCP server reads it, and the
// answers to a call refused before the server sees it: what
// RequireToolScopes does with a request, for a caller that holds the body
// but no http.Request, such as an Envoy external authorization server
// (pontive-spec 58 D6, D8).

// The reasons ReadMCPMessages refuses a body, for errors.Is.
var (
	// ErrNotJSONRPC is a body that is not JSON, or JSON that is neither an
	// object nor an array: no JSON-RPC message an MCP server would run.
	// RequireToolScopes passes it on, and the MCP server refuses it itself;
	// ErrorResponse answers it 400 with the JSON-RPC error -32700.
	ErrNotJSONRPC = errors.New("resourceserver: the body is not a JSON-RPC message or batch")
	// ErrAmbiguousJSONRPC is a body JSON readers read differently: a message,
	// or a tools/call's params, naming one of the members read here twice
	// (id, method, params; name, arguments, requestState), or in another
	// case, as "Method", which a reader matching names case-insensitively
	// takes for it; data after the message or batch, which a reader that
	// decodes the first value ignores; or bytes that are not UTF-8. No MCP
	// client sends one, and a gate reading it one way while the server reads
	// it another would let a call through unchecked, so RequireToolScopes
	// refuses it: ErrorResponse answers it 400 with the JSON-RPC error
	// -32600.
	ErrAmbiguousJSONRPC = errors.New("resourceserver: the JSON-RPC body can be read more than one way")
)

// JSON-RPC 2.0 error codes, and MCP's for a header that disagrees with the
// body (SEP-2243).
const (
	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeHeaderMismatch = -32020
)

// MCPMessages are an MCP request body's JSON-RPC messages, as
// ReadMCPMessages reads them.
type MCPMessages struct {
	// Batch is true for a JSON array of messages, which only MCP 2025-03-26
	// clients send.
	Batch bool
	// Messages are the body's messages in order: one, unless Batch. A batch
	// element that is not a JSON object is left out: no MCP server runs it.
	Messages []MCPMessage
}

// ToolCalls are the messages that are tools/call requests with a name.
func (m MCPMessages) ToolCalls() []MCPMessage {
	var calls []MCPMessage
	for _, msg := range m.Messages {
		if msg.ToolCall != nil {
			calls = append(calls, msg)
		}
	}
	return calls
}

// MCPMessage is one JSON-RPC message of an MCP request body.
type MCPMessage struct {
	// ID is the message's id as sent; nil for a notification, which has none.
	ID json.RawMessage
	// Method is the method of a request or a notification; "" for a
	// response, or a method that is not a string.
	Method string
	// ToolCall is a tools/call's params; nil for any other message, and for
	// a tools/call whose name is not a string, which the MCP server refuses
	// as invalid params.
	ToolCall *MCPToolCall
}

// MCPToolCall is a tools/call's params, as an MCP client sends them.
type MCPToolCall struct {
	// Name is the tool's name, params.name.
	Name string
	// Arguments are params.arguments as sent; {} when the call sent none or
	// null. ArgumentsDigest digests them.
	Arguments json.RawMessage
	// RequestState is params.requestState, the state an MCP 2026-07-28 call
	// echoes in a later round of the call; "" when absent or not a string.
	RequestState string
}

// ReadMCPMessages reads the JSON-RPC messages of an MCP request body, a
// single message or a 2025-03-26 batch, as RequireToolScopes reads them
// before the MCP transport does. Member names are matched exactly, as the
// official MCP SDKs match them. It returns ErrNotJSONRPC for a body that is
// no JSON-RPC message, and ErrAmbiguousJSONRPC for one JSON readers read
// differently, which must be refused, not passed on.
func ReadMCPMessages(body []byte) (MCPMessages, error) {
	// Trimmed as broadly as any reader might, so that no reader finds a
	// message here that this one does not.
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return MCPMessages{}, fmt.Errorf("%w: it is empty", ErrNotJSONRPC)
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	var value json.RawMessage
	if err := dec.Decode(&value); err != nil {
		return MCPMessages{}, fmt.Errorf("%w: %w", ErrNotJSONRPC, err)
	}
	if dec.InputOffset() != int64(len(trimmed)) {
		return MCPMessages{}, fmt.Errorf("%w: data follows the message", ErrAmbiguousJSONRPC)
	}
	if !utf8.Valid(trimmed) {
		return MCPMessages{}, fmt.Errorf("%w: it is not UTF-8", ErrAmbiguousJSONRPC)
	}
	switch trimmed[0] {
	case '[':
		var elements []json.RawMessage
		if err := json.Unmarshal(value, &elements); err != nil {
			return MCPMessages{}, fmt.Errorf("%w: %w", ErrNotJSONRPC, err)
		}
		msgs := MCPMessages{Batch: true, Messages: make([]MCPMessage, 0, len(elements))}
		for _, raw := range elements {
			if len(raw) == 0 || raw[0] != '{' {
				continue
			}
			m, err := readMessage(raw)
			if err != nil {
				return MCPMessages{}, err
			}
			msgs.Messages = append(msgs.Messages, m)
		}
		return msgs, nil
	case '{':
		m, err := readMessage(value)
		if err != nil {
			return MCPMessages{}, err
		}
		return MCPMessages{Messages: []MCPMessage{m}}, nil
	}
	return MCPMessages{}, fmt.Errorf("%w: it is neither an object nor an array", ErrNotJSONRPC)
}

// readMessage reads one JSON-RPC message, a JSON object.
func readMessage(raw json.RawMessage) (MCPMessage, error) {
	members, err := readMembers(raw, "id", "method", "params")
	if err != nil {
		return MCPMessage{}, err
	}
	m := MCPMessage{ID: members["id"]}
	// A method or a name that is not a string is no call the server runs:
	// it refuses it as an invalid request or invalid params.
	m.Method, _ = jsonString(members["method"])
	params := members["params"]
	if m.Method != "tools/call" || len(params) == 0 || params[0] != '{' {
		return m, nil
	}
	p, err := readMembers(params, "name", "arguments", "requestState")
	if err != nil {
		return MCPMessage{}, err
	}
	name, ok := jsonString(p["name"])
	if !ok {
		return m, nil
	}
	call := &MCPToolCall{Name: name, Arguments: toolArguments(p["arguments"])}
	call.RequestState, _ = jsonString(p["requestState"])
	m.ToolCall = call
	return m, nil
}

// jsonString is a JSON value that is a string, and whether it is one.
func jsonString(raw json.RawMessage) (string, bool) {
	var s string
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

// readMembers reads the named members of a JSON object, each value as sent.
// A member named twice, or named in another case, is ErrAmbiguousJSONRPC:
// readers disagree on which one counts.
func readMembers(object json.RawMessage, names ...string) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(object))
	if _, err := dec.Token(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotJSONRPC, err)
	}
	out := make(map[string]json.RawMessage, len(names))
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrNotJSONRPC, err)
		}
		member, _ := tok.(string)
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrNotJSONRPC, err)
		}
		for _, name := range names {
			if !strings.EqualFold(member, name) {
				continue
			}
			if member != name {
				return nil, fmt.Errorf("%w: the member %q, which some readers take for %q", ErrAmbiguousJSONRPC, member, name)
			}
			if _, twice := out[name]; twice {
				return nil, fmt.Errorf("%w: the member %q is named twice", ErrAmbiguousJSONRPC, name)
			}
			out[name] = value
		}
	}
	return out, nil
}

// toolArguments are a call's arguments as sent, {} for none or null.
func toolArguments(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 || string(raw) == "null" {
		return json.RawMessage("{}")
	}
	return raw
}

// ArgumentsDigest is the details digest of a tool call's arguments
// (pontive-spec 51 §6.2): "sha256:" and the lowercase hex SHA-256 of their
// RFC 8785 canonical JSON, approval.DigestJSON. It is the digest the tool
// gate binds a one-call approval to, and every Pontive SDK's. Arguments that
// are absent or null digest as {}. Arguments naming a member twice are an
// error: readers disagree on which one counts.
func ArgumentsDigest(arguments json.RawMessage) (string, error) {
	return approval.DigestJSON(toolArguments(arguments))
}

// The MCP 2026-07-28 headers that name a call, so that intermediaries can
// route it without reading the body (SEP-2243).
const (
	headerMCPMethod = "Mcp-Method"
	headerMCPName   = "Mcp-Name"
)

// MCPHeaderMismatchError is a request whose Mcp-Method or Mcp-Name header
// disagrees with its body, or is sent more than once (MCP 2026-07-28,
// SEP-2243). A server that reads the body refuses it, 400 with the
// JSON-RPC error -32020 HeaderMismatch; a gate that decided by one while the
// server ran the other would check one call and let another run.
type MCPHeaderMismatchError struct {
	// Header is Mcp-Method or Mcp-Name.
	Header string
	// HeaderValue is the header's value, its =?base64?…?= wrapping
	// undone; BodyValue is the body's method or tool name, "" for a body
	// that names no tool.
	HeaderValue, BodyValue string
	// Repeated is true when the header was sent more than once.
	Repeated bool
	// ID is the message's id, which the answer names.
	ID json.RawMessage
}

func (e *MCPHeaderMismatchError) Error() string {
	if e.Repeated {
		return fmt.Sprintf("header mismatch: the %s header is sent more than once", e.Header)
	}
	return fmt.Sprintf("header mismatch: the %s header is %q, and the body's is %q", e.Header, e.HeaderValue, e.BodyValue)
}

// Response is the refusal's answer, as data: 400 and the JSON-RPC error
// -32020 for the message's id, as an MCP server answers it.
func (e *MCPHeaderMismatchError) Response() *pontive.Response {
	return jsonrpcError(http.StatusBadRequest, e.ID, codeHeaderMismatch, e.Error())
}

// CheckMCPHeaders compares the Mcp-Method and Mcp-Name headers of a request
// with its JSON-RPC message, each whenever the client sent it, whether or
// not it sent the other: Mcp-Method with the method, and Mcp-Name with a
// tools/call's tool name, decoded from its =?base64?…?= wrapping for a name
// that is not header-safe. A header that disagrees, is sent twice or does
// not decode is an *MCPHeaderMismatchError.
//
// Mcp-Name on a message that is not a tools/call disagrees with it too, as
// a wrong Mcp-Method does, its body value "": the header names something
// the body has no name for. The two other methods MCP 2026-07-28 gives the
// header to (SEP-2243), prompts/get with the prompt's name and
// resources/read with the resource's URI, are the exception: their Mcp-Name
// is theirs, and is not compared here, since a gate reads no params but a
// tools/call's; the MCP server compares it. Clients before MCP 2026-07-28
// send neither header, which passes. A batch's messages carry no headers of
// their own.
func CheckMCPHeaders(h http.Header, m MCPMessage) error {
	method, err := mcpHeader(h, headerMCPMethod, m.ID)
	if err != nil {
		return err
	}
	if method != nil && *method != m.Method {
		return &MCPHeaderMismatchError{Header: headerMCPMethod, HeaderValue: *method, BodyValue: m.Method, ID: m.ID}
	}
	name, err := mcpHeader(h, headerMCPName, m.ID)
	if err != nil || name == nil {
		return err
	}
	switch m.Method {
	case "tools/call":
	case "prompts/get", "resources/read":
		return nil
	default:
		if decoded, ok := decodeHeaderValue(*name); ok {
			*name = decoded
		}
		return &MCPHeaderMismatchError{Header: headerMCPName, HeaderValue: *name, ID: m.ID}
	}
	var body string
	if m.ToolCall != nil {
		body = m.ToolCall.Name
	}
	decoded, ok := decodeHeaderValue(*name)
	if !ok || m.ToolCall == nil || decoded != body {
		if ok {
			*name = decoded
		}
		return &MCPHeaderMismatchError{Header: headerMCPName, HeaderValue: *name, BodyValue: body, ID: m.ID}
	}
	return nil
}

// mcpHeader is a header sent at most once: nil when not sent.
func mcpHeader(h http.Header, name string, id json.RawMessage) (*string, error) {
	values := h.Values(name)
	switch len(values) {
	case 0:
		return nil, nil
	case 1:
		return &values[0], nil
	}
	return nil, &MCPHeaderMismatchError{Header: name, Repeated: true, ID: id}
}

// decodeHeaderValue undoes the =?base64?…?= wrapping of a value that is not
// header-safe (SEP-2243); false when it does not decode.
func decodeHeaderValue(v string) (string, bool) {
	inner, ok := strings.CutPrefix(v, "=?base64?")
	if !ok {
		return v, true
	}
	inner, ok = strings.CutSuffix(inner, "?=")
	if !ok {
		return v, true
	}
	decoded, err := base64.StdEncoding.DecodeString(inner)
	if err != nil {
		return "", false
	}
	return string(decoded), true
}

// ToolErrorResponse is the answer to one MCP tools/call refused with text,
// as data: HTTP 200 and a JSON-RPC result for the call's id whose one text
// content is text, with isError true (pontive-spec 51 §7.2, 56 §6.2).
// RequireToolScopes answers a call waiting for a person's approval with it.
// An MCP client hands it to its model as the tool's answer, where an HTTP
// refusal would be a failed request. text is the refusal's words:
// approval.RequiredError.ToolResultText, or transactions.ToolResultText for a
// decision's. An id that is not JSON is sent as null.
func ToolErrorResponse(id json.RawMessage, text string) *pontive.Response {
	result := map[string]any{
		"content": []map[string]string{{"type": "text", "text": text}},
		"isError": true,
	}
	return respond.JSON(http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": jsonrpcID(id), "result": result})
}

// jsonrpcError is an answer with a JSON-RPC error for id.
func jsonrpcError(status int, id json.RawMessage, code int, message string) *pontive.Response {
	return respond.JSON(status, map[string]any{
		"jsonrpc": "2.0", "id": jsonrpcID(id),
		"error": map[string]any{"code": code, "message": message},
	})
}

// jsonrpcID is id, or null when there is none or it is not JSON.
func jsonrpcID(id json.RawMessage) json.RawMessage {
	if len(id) == 0 || !json.Valid(id) {
		return json.RawMessage("null")
	}
	return id
}
