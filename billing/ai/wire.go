package ai

import (
	"bytes"
	"encoding/json"
	"math"
	"net/http"
	"net/url"
	"regexp"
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

// threadMessages is OpenAI's Assistants path for a thread's messages, which
// is no LLM call.
var threadMessages = regexp.MustCompile(`/threads/[^/]+/messages$`)

// kindOf is the request's wire format, by its method and its path's end.
func kindOf(r *http.Request) kind {
	if r.Method != http.MethodPost || r.URL == nil {
		return kindNone
	}
	p := strings.TrimRight(r.URL.Path, "/")
	switch {
	case threadMessages.MatchString(p):
		return kindNone
	case strings.HasSuffix(p, "/chat/completions"):
		return kindChat
	case strings.HasSuffix(p, "/responses"):
		return kindResponses
	case strings.HasSuffix(p, "/embeddings"):
		return kindEmbeddings
	case strings.HasSuffix(p, "/messages"):
		return kindMessages
	}
	return kindNone
}

func (k kind) provider() string {
	if k == kindMessages {
		return providerAnthropic
	}
	return providerOpenAI
}

// countFields are the fields each count endpoint takes: Anthropic's
// POST …/messages/count_tokens and OpenAI's POST …/responses/input_tokens.
// The rest of the call's body, such as max_tokens and stream, is left out.
var countFields = map[kind][]string{
	kindMessages: {"model", "messages", "system", "tools", "tool_choice", "thinking", "output_config", "speed", "cache_control"},
	kindResponses: {
		"model", "input", "instructions", "tools", "tool_choice", "parallel_tool_calls", "previous_response_id",
		"conversation", "reasoning", "text", "truncation", "personality", "access_programs",
	},
}

// countSegments are each format's count endpoint, under the call's path.
var countSegments = map[kind]string{
	kindMessages:  "count_tokens",
	kindResponses: "input_tokens",
}

// countableTool is an Anthropic tool type the count endpoint takes: a
// client tool, an Anthropic-defined client tool, or the advisor tool.
var countableTool = regexp.MustCompile(`^(custom$|bash_|text_editor_|computer_|memory_|advisor_)`)

// request is an LLM call as the transport read it.
type request struct {
	kind      kind
	model     string
	stream    bool
	maxOutput int64 // 0 for embeddings
	estimate  int64 // the input's tokens, at least 1
	estimated bool  // estimate is an estimate; embeddings of token ids are exact
	countable bool  // the count endpoint can count it
	body      []byte
	fields    map[string]json.RawMessage
}

// parseRequest reads a call's body. why says why it cannot be metered: not
// a JSON object, or no model.
func parseRequest(k kind, body []byte, u *url.URL, b *binding) (r *request, why string) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil || fields == nil {
		return nil, "the request body is not a JSON object"
	}
	r = &request{kind: k, body: body, fields: fields}
	_ = json.Unmarshal(fields["model"], &r.model)
	if r.model == "" && k != kindMessages {
		r.model = deployment(u)
	}
	if r.model == "" {
		return nil, "the request names no model"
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

	t := estimateInput(k, fields)
	r.estimate = max(1, t.exact+int64(math.Ceil(float64(t.bytes)/b.divisor))+t.parts*b.allowance)
	r.estimated = t.bytes > 0 || t.parts > 0
	r.countable = countable(k, fields)

	if k == kindChat && r.stream {
		r.body = includeUsage(body, fields)
	}
	return r, ""
}

// deployment is an Azure OpenAI path's deployment, the model of a body that
// names none.
func deployment(u *url.URL) string {
	if u == nil {
		return ""
	}
	parts := strings.Split(u.Path, "/")
	for i, p := range parts {
		if p == "deployments" && i+2 < len(parts) {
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

// present reports whether a field is set to something other than null.
func present(raw json.RawMessage) bool {
	s := bytes.TrimSpace(raw)
	return len(s) > 0 && !bytes.Equal(s, []byte("null"))
}

// countable reports whether the format's count endpoint takes the request.
// Anthropic's refuses server tools other than the advisor tool, the MCP
// connector, container uploads, and image or document blocks with a url or
// file source; such a request is not stripped and counted in part, since
// what remains may not be a valid request. OpenAI's takes no stored prompt.
// Chat Completions and Embeddings have no count endpoint.
func countable(k kind, fields map[string]json.RawMessage) bool {
	switch k {
	case kindResponses:
		return !present(fields["prompt"])
	case kindMessages:
		if present(fields["mcp_servers"]) {
			return false
		}
		var tools []map[string]any
		_ = json.Unmarshal(fields["tools"], &tools)
		for _, tool := range tools {
			if t, ok := tool["type"]; ok && t != nil {
				s, isString := t.(string)
				if !isString || !countableTool.MatchString(s) {
					return false
				}
			}
		}
		for _, f := range [...]string{"messages", "system"} {
			var v any
			if json.Unmarshal(fields[f], &v) == nil && uncountableSource(v) {
				return false
			}
		}
		return true
	}
	return false
}

// uncountableSource reports whether content holds a container upload, or
// an image or a document with a url or file source.
func uncountableSource(v any) bool {
	switch x := v.(type) {
	case []any:
		for _, y := range x {
			if uncountableSource(y) {
				return true
			}
		}
	case map[string]any:
		t, _ := x["type"].(string)
		if t == "container_upload" {
			return true
		}
		if src, ok := x["source"].(map[string]any); ok && (t == "image" || t == "document") {
			if st, _ := src["type"].(string); st == "url" || st == "file" {
				return true
			}
		}
		for _, y := range x {
			if uncountableSource(y) {
				return true
			}
		}
	}
	return false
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

// tally is a request's input as the estimate counts it (pontive-spec 57
// §7.4, OD-11): the UTF-8 bytes of its text, the parts priced by size, and
// the tokens given as token ids, which need no estimate.
type tally struct {
	bytes, parts, exact int64
}

// media are the parts priced by size, not by bytes of text: each takes the
// allowance.
var media = map[string]bool{
	"image": true, "image_url": true, "input_image": true, "document": true, "file": true, "input_file": true,
	"input_audio": true, "audio": true, "container_upload": true,
}

// notText are keys that carry ids, enums or signatures, not text the model
// reads.
var notText = map[string]bool{
	"type": true, "role": true, "id": true, "tool_use_id": true, "call_id": true, "cache_control": true,
	"signature": true, "media_type": true, "detail": true, "status": true, "prompt_cache_breakpoint": true,
}

// estimateInput tallies the fields of the request the model reads as input.
func estimateInput(k kind, fields map[string]json.RawMessage) tally {
	var t tally
	walkField := func(name string) {
		var v any
		if json.Unmarshal(fields[name], &v) == nil {
			t.walk(v)
		}
	}
	switch k {
	case kindMessages:
		walkField("system")
		walkField("messages")
		t.definition(fields["tools"])
	case kindChat:
		walkField("messages")
		if present(fields["tools"]) {
			t.definition(fields["tools"])
		} else {
			t.definition(fields["functions"])
		}
		t.definition(fields["response_format"])
	case kindResponses:
		walkField("instructions")
		walkField("input")
		t.definition(fields["tools"])
		var text struct {
			Format json.RawMessage `json:"format"`
		}
		_ = json.Unmarshal(fields["text"], &text)
		t.definition(text.Format)
	case kindEmbeddings:
		// Strings, or token ids: a list of numbers, or a list of such lists.
		var input any
		_ = json.Unmarshal(fields["input"], &input)
		items := []any{input}
		if list, ok := input.([]any); ok && len(list) > 0 {
			if _, number := list[0].(float64); !number {
				items = list
			}
		}
		for _, item := range items {
			if ids, ok := tokenIDs(item); ok {
				t.exact += ids
			} else {
				t.walk(item)
			}
		}
	}
	return t
}

// tokenIDs is the length of a list of numbers.
func tokenIDs(v any) (int64, bool) {
	list, ok := v.([]any)
	if !ok {
		return 0, false
	}
	for _, x := range list {
		if _, number := x.(float64); !number {
			return 0, false
		}
	}
	return int64(len(list)), true
}

// walk tallies text in any shape of content: strings by their bytes, media
// parts at the allowance.
func (t *tally) walk(v any) {
	switch x := v.(type) {
	case string:
		t.bytes += int64(len(x))
	case []any:
		for _, y := range x {
			t.walk(y)
		}
	case map[string]any:
		if typ, _ := x["type"].(string); media[typ] {
			// A plain-text or content document is text the model reads; any
			// other is priced by its size.
			src, _ := x["source"].(map[string]any)
			st, _ := src["type"].(string)
			if typ == "document" && (st == "text" || st == "content") {
				if data, ok := src["data"]; ok && data != nil {
					t.walk(data)
				} else {
					t.walk(src["content"])
				}
				t.walk(x["title"])
				t.walk(x["context"])
				return
			}
			t.parts++
			return
		}
		for k, y := range x {
			if !notText[k] {
				t.walk(y)
			}
		}
	}
}

// definition tallies a definition the model reads whole, keys included:
// tools and output schemas.
func (t *tally) definition(raw json.RawMessage) {
	if !present(raw) {
		return
	}
	var compact bytes.Buffer
	if json.Compact(&compact, raw) == nil {
		t.bytes += int64(compact.Len())
	}
}
