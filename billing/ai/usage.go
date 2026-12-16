package ai

import (
	"bytes"
	"encoding/json"
	"strings"
)

// maxCaptured bounds a captured JSON value and one server-sent event's
// data; larger ones are skipped.
const maxCaptured = 16 << 20

// tokens are a call's tokens by type, as settled (pontive-spec 57 §7.4,
// step 4).
type tokens struct {
	input, cached, cacheWrite, output int64
	// inputEstimated and outputEstimated mark a type the provider did not
	// report, estimated from the request or the stream.
	inputEstimated, outputEstimated bool
}

// wireUsage is a usage object of any of the four formats.
type wireUsage struct {
	// Anthropic Messages; OpenAI Responses' input_tokens and output_tokens.
	InputTokens              *int64 `json:"input_tokens"`
	OutputTokens             *int64 `json:"output_tokens"`
	CacheCreationInputTokens *int64 `json:"cache_creation_input_tokens"`
	CacheReadInputTokens     *int64 `json:"cache_read_input_tokens"`
	// OpenAI Chat Completions and Embeddings.
	PromptTokens     *int64 `json:"prompt_tokens"`
	CompletionTokens *int64 `json:"completion_tokens"`
	// The cached part of OpenAI's input, which its input counts include.
	PromptTokensDetails *details `json:"prompt_tokens_details"`
	InputTokensDetails  *details `json:"input_tokens_details"`
}

type details struct {
	CachedTokens     *int64 `json:"cached_tokens"`
	CacheWriteTokens *int64 `json:"cache_write_tokens"`
}

// meter reads a response's usage as it streams by, for one wire format.
type meter struct {
	kind   kind
	stream bool

	// Anthropic's counts, each the latest the stream reported: message_start
	// carries them, and message_delta's usage is cumulative.
	in, out, cacheRead, cacheCreate *int64
	// openAI is OpenAI's usage, once reported.
	openAI *wireUsage
	// final is true once the response's final usage was read.
	final bool
	// deltas are the content deltas a stream carried.
	deltas int64
	model  string
	id     string

	top *topLevel // a JSON response's top-level usage, model and id
	sse sse       // a stream's events
}

func newMeter(k kind, stream bool) *meter {
	m := &meter{kind: k, stream: stream}
	if stream {
		m.sse.on = m.event
	} else {
		m.top = newTopLevel("usage", "model", "id")
	}
	return m
}

// write reads the next bytes of the response body.
func (m *meter) write(p []byte) {
	if m.stream {
		m.sse.write(p)
		return
	}
	m.top.write(p)
}

// end reads what is left at the end of the body.
func (m *meter) end() {
	if m.stream {
		m.sse.flush()
		return
	}
	_ = json.Unmarshal(m.top.values["model"], &m.model)
	_ = json.Unmarshal(m.top.values["id"], &m.id)
	raw, ok := m.top.values["usage"]
	if !ok {
		return
	}
	var u wireUsage
	if json.Unmarshal(raw, &u) != nil {
		return
	}
	m.take(&u, true)
}

// take keeps a usage object; final marks it the response's last word.
func (m *meter) take(u *wireUsage, final bool) {
	if m.kind == kindMessages {
		for _, f := range [...]struct {
			to **int64
			v  *int64
		}{
			{&m.in, u.InputTokens}, {&m.out, u.OutputTokens},
			{&m.cacheRead, u.CacheReadInputTokens}, {&m.cacheCreate, u.CacheCreationInputTokens},
		} {
			if f.v != nil {
				*f.to = f.v
			}
		}
	} else {
		m.openAI = u
	}
	if final {
		m.final = true
	}
}

// event reads one server-sent event's data.
func (m *meter) event(data []byte) {
	switch m.kind {
	case kindMessages:
		var e struct {
			Type    string `json:"type"`
			Message *struct {
				ID    string     `json:"id"`
				Model string     `json:"model"`
				Usage *wireUsage `json:"usage"`
			} `json:"message"`
			Usage *wireUsage `json:"usage"`
			Delta *struct {
				Type string `json:"type"`
			} `json:"delta"`
		}
		if json.Unmarshal(data, &e) != nil {
			return
		}
		switch e.Type {
		case "message_start":
			if e.Message != nil {
				m.id, m.model = e.Message.ID, e.Message.Model
				if e.Message.Usage != nil {
					m.take(e.Message.Usage, false)
				}
			}
		case "content_block_delta":
			if e.Delta == nil || e.Delta.Type != "signature_delta" {
				m.deltas++
			}
		case "message_delta":
			if e.Usage != nil {
				m.take(e.Usage, e.Usage.OutputTokens != nil)
			}
		}
	case kindChat:
		if string(bytes.TrimSpace(data)) == "[DONE]" {
			return
		}
		var c struct {
			ID      string `json:"id"`
			Model   string `json:"model"`
			Choices []struct {
				Delta *chatDelta `json:"delta"`
			} `json:"choices"`
			Usage *wireUsage `json:"usage"`
		}
		if json.Unmarshal(data, &c) != nil {
			return
		}
		if c.ID != "" {
			m.id = c.ID
		}
		if c.Model != "" {
			m.model = c.Model
		}
		for _, ch := range c.Choices {
			if d := ch.Delta; d != nil && (d.Content != "" || d.Refusal != "" || len(d.ToolCalls) > 0 || d.ReasoningContent != "") {
				m.deltas++
			}
		}
		if c.Usage != nil {
			m.take(c.Usage, true)
		}
	case kindResponses:
		var e struct {
			Type     string `json:"type"`
			Response *struct {
				ID    string     `json:"id"`
				Model string     `json:"model"`
				Usage *wireUsage `json:"usage"`
			} `json:"response"`
		}
		if json.Unmarshal(data, &e) != nil {
			return
		}
		if e.Response != nil {
			if e.Response.ID != "" {
				m.id = e.Response.ID
			}
			if e.Response.Model != "" {
				m.model = e.Response.Model
			}
		}
		switch {
		case strings.HasSuffix(e.Type, ".delta"):
			m.deltas++
		case e.Type == "response.completed" || e.Type == "response.incomplete" || e.Type == "response.failed":
			if e.Response != nil && e.Response.Usage != nil {
				m.take(e.Response.Usage, true)
			}
		}
	}
}

// chatDelta is a Chat Completions chunk's delta, as far as it carries
// content: text, a refusal, tool calls or reasoning.
type chatDelta struct {
	Content          string            `json:"content"`
	Refusal          string            `json:"refusal"`
	ToolCalls        []json.RawMessage `json:"tool_calls"`
	ReasoningContent string            `json:"reasoning_content"`
}

// tokens are the call's tokens to settle. reported is false when the
// provider reported no usage, so nothing is known but what was held.
// input is the input held, estimated or not, for a stream that ended before
// its usage.
func (m *meter) tokens(input int64, estimated bool) (t tokens, reported bool) {
	switch m.kind {
	case kindMessages:
		if m.in == nil && m.out == nil {
			break
		}
		t = tokens{input: val(m.in), cached: val(m.cacheRead), cacheWrite: val(m.cacheCreate), output: val(m.out)}
		if m.in == nil {
			// Never reported: the input held.
			t.input, t.inputEstimated = input, estimated
		}
		if !m.final && m.deltas > t.output {
			// A stream that stopped early reported only message_start's
			// output; what it received is at least one token a delta.
			t.output, t.outputEstimated = m.deltas, true
		}
		return t, true
	default:
		if u := m.openAI; u != nil {
			var in, out int64
			var d *details
			if m.kind == kindResponses {
				in, out, d = val(u.InputTokens), val(u.OutputTokens), u.InputTokensDetails
			} else {
				in, out, d = val(u.PromptTokens), val(u.CompletionTokens), u.PromptTokensDetails
			}
			if d != nil {
				t.cached, t.cacheWrite = val(d.CachedTokens), val(d.CacheWriteTokens)
			}
			t.input, t.output = max(0, in-t.cached-t.cacheWrite), out
			return t, true
		}
	}
	if !m.stream {
		return tokens{}, false
	}
	// A stream that ended before the provider reported any usage: the
	// input held, and a token for each content delta received
	// (pontive-spec 57 §7.4, step 5).
	return tokens{input: input, inputEstimated: estimated, output: m.deltas, outputEstimated: true}, true
}

func val(p *int64) int64 {
	if p == nil || *p < 0 {
		return 0
	}
	return *p
}

// sse splits a server-sent event stream into events, handing each one's
// data to on.
type sse struct {
	on      func(data []byte)
	line    []byte
	data    []byte
	hasData bool
	tooBig  bool
}

func (s *sse) write(p []byte) {
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			s.add(p)
			return
		}
		s.add(p[:i])
		s.endLine()
		p = p[i+1:]
	}
}

func (s *sse) add(p []byte) {
	if len(s.line)+len(p) > maxCaptured {
		s.tooBig = true
		return
	}
	s.line = append(s.line, p...)
}

func (s *sse) endLine() {
	line := bytes.TrimSuffix(s.line, []byte("\r"))
	switch {
	case s.tooBig:
		s.data, s.hasData, s.tooBig = s.data[:0], false, false
	case len(line) == 0:
		s.dispatch()
	case bytes.HasPrefix(line, []byte("data:")):
		v := bytes.TrimPrefix(line[5:], []byte(" "))
		if s.hasData {
			s.data = append(s.data, '\n')
		}
		if len(s.data)+len(v) <= maxCaptured {
			s.data = append(s.data, v...)
			s.hasData = true
		}
	}
	s.line = s.line[:0]
}

func (s *sse) dispatch() {
	if s.hasData {
		s.on(s.data)
	}
	s.data, s.hasData = s.data[:0], false
}

// flush dispatches an event the stream ended without its blank line.
func (s *sse) flush() {
	if len(s.line) > 0 {
		s.endLine()
	}
	s.dispatch()
}

// topLevel captures the values of chosen keys at the top level of a JSON
// object as its bytes stream by, without keeping the rest: a response's
// usage, model and id, however large its content.
type topLevel struct {
	want   map[string]bool
	values map[string][]byte

	depth      int
	inString   bool
	escaped    bool
	inKey      bool
	key        []byte
	afterColon bool
	capturing  bool
	captured   []byte
	capKey     string
}

func newTopLevel(keys ...string) *topLevel {
	t := &topLevel{want: map[string]bool{}, values: map[string][]byte{}}
	for _, k := range keys {
		t.want[k] = true
	}
	return t
}

func (t *topLevel) write(p []byte) {
	for _, c := range p {
		t.byte(c)
	}
}

func (t *topLevel) byte(c byte) {
	if t.capturing {
		if len(t.captured) >= maxCaptured {
			t.capturing, t.captured = false, nil
		} else {
			t.captured = append(t.captured, c)
		}
	}
	if t.inString {
		switch {
		case t.escaped:
			t.escaped = false
		case c == '\\':
			t.escaped = true
		case c == '"':
			t.inString = false
			if t.inKey {
				t.inKey = false
				return
			}
			if t.capturing && t.depth == 1 {
				t.done(0) // a string value ends
			}
			return
		}
		if t.inKey {
			t.key = append(t.key, c)
		}
		return
	}
	switch c {
	case '"':
		t.inString = true
		if t.depth == 1 && !t.afterColon {
			t.inKey, t.key = true, t.key[:0]
			return
		}
		t.start(c)
	case ':':
		if t.depth == 1 {
			t.afterColon = true
		}
	case '{', '[':
		t.start(c)
		t.depth++
	case '}', ']':
		t.depth--
		switch {
		case t.capturing && t.depth == 1:
			t.done(0) // an object or array value ends
		case t.capturing && t.depth == 0:
			t.done(1) // a number, true, false or null ends with the object
		}
	case ',':
		if t.depth == 1 {
			if t.capturing {
				t.done(1) // a number, true, false or null ends
			}
			t.afterColon = false
		}
	case ' ', '\t', '\r', '\n':
	default:
		t.start(c)
	}
}

// start begins a value at the top level; it is captured when its key is
// wanted.
func (t *topLevel) start(c byte) {
	if t.depth != 1 || !t.afterColon {
		return
	}
	t.afterColon = false
	if k := string(t.key); t.want[k] {
		t.capturing, t.capKey, t.captured = true, k, append(t.captured[:0], c)
	}
}

// done ends the captured value, less its last trim bytes.
func (t *topLevel) done(trim int) {
	v := t.captured[:len(t.captured)-trim]
	t.values[t.capKey] = append([]byte(nil), bytes.TrimSpace(v)...)
	t.capturing = false
}
