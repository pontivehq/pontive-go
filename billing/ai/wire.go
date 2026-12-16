package ai

import (
	"bytes"
	"encoding/json"
	"math"
	"net/http"
	"net/url"
	"strings"
)

// kind is a wire format the transport meters (pontive-spec 57 §7.3).
type kind int

const (
	kindNone       kind = iota
	kindChat            // OpenAI Chat Completions
	kindResponses       // OpenAI Responses
	kindMessages        // Anthropic Messages
	kindEmbeddings      // OpenAI Embeddings
)

// The providers, as the lines' provider property names them, by the wire
// format the call speaks.
const (
	providerOpenAI    = "openai"
	providerAnthropic = "anthropic"
)

// kindOf is the request's wire format, by its method and its path's end.
func kindOf(r *http.Request) kind {
	if r.Method != http.MethodPost || r.URL == nil {
		return kindNone
	}
	p := strings.TrimSuffix(r.URL.Path, "/")
	switch {
	case strings.HasSuffix(p, "/chat/completions"):
		return kindChat
	case strings.HasSuffix(p, "/responses"):
		return kindResponses
	case strings.HasSuffix(p, "/messages"):
		return kindMessages
	case strings.HasSuffix(p, "/embeddings"):
		return kindEmbeddings
	}
	return kindNone
}

func (k kind) provider() string {
	if k == kindMessages {
		return providerAnthropic
	}
	return providerOpenAI
}

// inputFields are the top-level fields whose content the model reads as
// input, by wire format.
var inputFields = map[kind][]string{
	kindMessages:   {"system", "messages", "tools", "tool_choice", "output_config"},
	kindChat:       {"messages", "tools", "functions", "response_format"},
	kindResponses:  {"instructions", "input", "tools", "text"},
	kindEmbeddings: {"input"},
}

// countFields are the fields each count endpoint takes: Anthropic's
// POST /v1/messages/count_tokens and OpenAI's POST
// /v1/responses/input_tokens. The rest of the call's body is left out.
var countFields = map[kind][]string{
	kindMessages: {"model", "messages", "system", "tools", "tool_choice", "thinking", "output_config", "cache_control", "speed"},
	kindResponses: {
		"model", "input", "instructions", "tools", "tool_choice", "parallel_tool_calls", "previous_response_id",
		"conversation", "reasoning", "text", "truncation", "personality", "access_programs",
	},
}

// countPaths are each format's count endpoint, beside the call's path.
var countPaths = map[kind][2]string{
	kindMessages:  {"/messages", "/messages/count_tokens"},
	kindResponses: {"/responses", "/responses/input_tokens"},
}

// Anthropic's server tools the count endpoint refuses: every one but the
// advisor tool, by the type's prefix.
var serverToolPrefixes = []string{"web_search_", "web_fetch_", "code_execution_", "tool_search_tool_", "mcp_toolset"}

// request is an LLM call as the transport read it.
type request struct {
	kind      kind
	model     string
	stream    bool
	maxOutput int64 // 0 for embeddings
	estimate  int64 // the input's estimated tokens
	countable bool  // the count endpoint can count it
	body      []byte
	fields    map[string]json.RawMessage
}

// parseRequest reads a call's body. ok is false for a body that is not the
// format's: not a JSON object, or, for /messages, without messages, such as
// another API's message on a thread.
func parseRequest(k kind, body []byte, u *url.URL, b *binding) (*request, bool) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil || fields == nil {
		return nil, false
	}
	if k == kindMessages {
		if _, ok := fields["messages"]; !ok {
			return nil, false
		}
	}
	r := &request{kind: k, body: body, fields: fields}
	_ = json.Unmarshal(fields["model"], &r.model)
	if r.model == "" {
		r.model = deployment(u)
	}
	_ = json.Unmarshal(fields["stream"], &r.stream)

	switch k {
	case kindMessages:
		r.maxOutput = intField(fields, "max_tokens")
	case kindChat:
		r.maxOutput = intField(fields, "max_completion_tokens")
		if r.maxOutput == 0 {
			r.maxOutput = intField(fields, "max_tokens")
		}
	case kindResponses:
		r.maxOutput = intField(fields, "max_output_tokens")
	}
	if k != kindEmbeddings && r.maxOutput <= 0 {
		r.maxOutput = b.defaultMaxOutput
	}
	if n := intField(fields, "n"); k == kindChat && n > 1 {
		r.maxOutput *= n
	}

	e := estimator{embeddings: k == kindEmbeddings}
	for _, f := range inputFields[k] {
		if raw, ok := fields[f]; ok {
			var v any
			if json.Unmarshal(raw, &v) == nil {
				e.walk(v)
			}
		}
	}
	r.estimate = max(1, int64(math.Ceil(float64(e.bytes)/b.divisor))+e.parts*b.allowance+e.tokens)
	_, counted := countPaths[k]
	r.countable = counted && !e.uncountable && countableTools(k, fields)

	if k == kindChat && r.stream {
		r.body = includeUsage(body, fields)
	}
	return r, true
}

// deployment is an Azure OpenAI path's deployment, the model of a body that
// names none.
func deployment(u *url.URL) string {
	if u == nil {
		return ""
	}
	parts := strings.Split(u.Path, "/")
	for i, p := range parts {
		if p == "deployments" && i+1 < len(parts) {
			return parts[i+1]
		}
	}
	return ""
}

// intField is a whole-number field, 0 when absent or not a number.
func intField(fields map[string]json.RawMessage, name string) int64 {
	var n float64
	if json.Unmarshal(fields[name], &n) != nil || n < 0 || n > math.MaxInt32 {
		return 0
	}
	return int64(n)
}

// countableTools reports whether the count endpoint takes the request's
// tools: Anthropic's refuses its server tools, other than the advisor
// tool, and the MCP connector.
func countableTools(k kind, fields map[string]json.RawMessage) bool {
	if k != kindMessages {
		return true
	}
	if _, ok := fields["mcp_servers"]; ok {
		return false
	}
	var tools []struct {
		Type string `json:"type"`
	}
	_ = json.Unmarshal(fields["tools"], &tools)
	for _, t := range tools {
		for _, p := range serverToolPrefixes {
			if strings.HasPrefix(t.Type, p) {
				return false
			}
		}
	}
	return true
}

// includeUsage sets stream_options.include_usage on a streamed Chat
// Completions request that does not set it, so the stream ends with a
// chunk carrying the usage (pontive-spec 57 §7.4, step 1).
func includeUsage(body []byte, fields map[string]json.RawMessage) []byte {
	raw, ok := fields["stream_options"]
	if !ok {
		// Inserted first, leaving the rest of the body as it came.
		i := bytes.IndexByte(body, '{')
		rest := bytes.TrimLeft(body[i+1:], " \t\r\n")
		sep := ","
		if len(rest) > 0 && rest[0] == '}' {
			sep = ""
		}
		out := make([]byte, 0, len(body)+40)
		out = append(out, body[:i+1]...)
		out = append(out, `"stream_options":{"include_usage":true}`+sep...)
		return append(out, body[i+1:]...)
	}
	var opts map[string]json.RawMessage
	if json.Unmarshal(raw, &opts) != nil {
		return body
	}
	if _, set := opts["include_usage"]; set {
		return body
	}
	if opts == nil {
		opts = map[string]json.RawMessage{} // null
	}
	opts["include_usage"] = json.RawMessage("true")
	fields["stream_options"], _ = json.Marshal(opts)
	out, err := json.Marshal(fields)
	if err != nil {
		return body
	}
	return out
}

// countBody is the call's body as the count endpoint takes it.
func (r *request) countBody() []byte {
	out := make(map[string]json.RawMessage, len(countFields[r.kind]))
	for _, f := range countFields[r.kind] {
		if v, ok := r.fields[f]; ok {
			out[f] = v
		}
	}
	b, _ := json.Marshal(out)
	return b
}

// estimator estimates a request's input tokens (pontive-spec 57 §7.4): the
// UTF-8 bytes of its text, the parts that are not text, and an embeddings
// request's token ids.
type estimator struct {
	embeddings  bool
	bytes       int64
	parts       int64
	tokens      int64
	uncountable bool
}

// skipped are keys whose values the model does not read as text: ids,
// signatures, encrypted reasoning and markers.
var skipped = map[string]bool{
	"type": true, "id": true, "tool_use_id": true, "call_id": true, "signature": true,
	"encrypted_content": true, "cache_control": true, "media_type": true,
}

func (e *estimator) walk(v any) {
	switch x := v.(type) {
	case string:
		e.bytes += int64(len(x))
	case float64:
		if e.embeddings {
			e.tokens++ // an embeddings input of token ids
		}
	case []any:
		for _, y := range x {
			e.walk(y)
		}
	case map[string]any:
		if e.part(x) {
			return
		}
		for k, y := range x {
			if !skipped[k] {
				e.walk(y)
			}
		}
	}
}

// part counts an image, audio, file or document part at the allowance, and
// a document of text by its text; false for any other object. An Anthropic
// part with a url or file source cannot be counted.
func (e *estimator) part(m map[string]any) bool {
	t, _ := m["type"].(string)
	src, _ := m["source"].(map[string]any)
	srcType, _ := src["type"].(string)
	switch t {
	case "image", "image_url", "input_image", "input_audio", "audio", "file", "input_file":
	case "document":
		switch srcType {
		case "text":
			e.walk(src["data"])
			return true
		case "content":
			e.walk(src["content"])
			return true
		}
	default:
		return false
	}
	if srcType == "url" || srcType == "file" {
		e.uncountable = true
	}
	e.parts++
	return true
}
