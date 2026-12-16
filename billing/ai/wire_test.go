package ai

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestTheMeteredPaths(t *testing.T) {
	for path, want := range map[string]kind{
		"/v1/chat/completions":                       kindChat,
		"/openai/deployments/gpt-x/chat/completions": kindChat,
		"/v1/responses":                              kindResponses,
		"/v1/responses/":                             kindResponses,
		"/v1/messages":                               kindMessages,
		"/gateway/anthropic/v1/messages":             kindMessages,
		"/v1/embeddings":                             kindEmbeddings,
		"/v1/messages/count_tokens":                  kindNone,
		"/v1/responses/input_tokens":                 kindNone,
		"/v1/responses/resp_1/cancel":                kindNone,
		"/v1/models":                                 kindNone,
		"/v1/chat/completions/chatcmpl_1/x":          kindNone,
	} {
		r, _ := http.NewRequest(http.MethodPost, "https://h"+path, nil)
		if got := kindOf(r); got != want {
			t.Errorf("%s: %v, want %v", path, got, want)
		}
	}
	r, _ := http.NewRequest(http.MethodGet, "https://h/v1/chat/completions", nil)
	if kindOf(r) != kindNone {
		t.Error("a GET is metered")
	}
}

func TestTheEstimate(t *testing.T) {
	b := &binding{divisor: 3, allowance: 100, defaultMaxOutput: 4096}
	for name, c := range map[string]struct {
		kind  kind
		body  string
		input int64
		max   int64
		count bool
	}{
		"text, rounded up":                    {kindChat, `{"messages":[{"role":"user","content":"abcdefg"}],"max_tokens":5}`, 4, 5, false},
		"max_completion_tokens first":         {kindChat, `{"messages":[],"max_tokens":5,"max_completion_tokens":9}`, 1, 9, false},
		"ids and signatures skipped":          {kindMessages, `{"max_tokens":10,"messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"abc","signature":"zzzzzzzzzzzzzzzzzzzz"},{"type":"tool_use","id":"toolu_1","name":"f","input":{"q":"ab"}}]}]}`, 5, 10, true},
		"parts at the allowance":              {kindResponses, `{"input":[{"role":"user","content":[{"type":"input_image","image_url":"data:image/png;base64,AAAA"},{"type":"input_file","file_id":"file_1"}]}]}`, 202, 4096, true},
		"a text document by its text":         {kindMessages, `{"max_tokens":1,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"text","media_type":"text/plain","data":"abcdefghi"}}]}]}`, 5, 1, true},
		"a url image cannot be counted":       {kindMessages, `{"max_tokens":1,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"url","url":"https://x"}}]}]}`, 102, 1, false},
		"the MCP connector cannot be counted": {kindMessages, `{"max_tokens":1,"mcp_servers":[],"messages":[]}`, 1, 1, false},
		"the advisor tool can be counted":     {kindMessages, `{"max_tokens":1,"tools":[{"type":"advisor_20260301","name":"advisor"}],"messages":[]}`, 3, 1, true},
		"embeddings of strings":               {kindEmbeddings, `{"input":["abc","def"]}`, 2, 0, false},
		"instructions and tools":              {kindResponses, `{"instructions":"abc","tools":[{"type":"function","name":"fn","parameters":{}}],"input":"d"}`, 2, 4096, true},
	} {
		r, ok := parseRequest(c.kind, []byte(c.body), &url.URL{Path: "/v1/x"}, b)
		if !ok {
			t.Errorf("%s: not parsed", name)
			continue
		}
		if r.estimate != c.input || r.maxOutput != c.max || r.countable != c.count {
			t.Errorf("%s: input %d, max %d, countable %v; want %d, %d, %v", name, r.estimate, r.maxOutput, r.countable, c.input, c.max, c.count)
		}
	}
	r, _ := parseRequest(kindChat, []byte(`{"messages":[]}`), &url.URL{Path: "/openai/deployments/gpt-x/chat/completions"}, b)
	if r.model != "gpt-x" {
		t.Errorf("an Azure deployment's model: %q", r.model)
	}
	if _, ok := parseRequest(kindChat, []byte(`[1]`), &url.URL{}, b); ok {
		t.Error("an array was parsed")
	}
}

func TestIncludeUsageIsSetOnlyWhenAbsent(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`{"stream":true,"messages":[]}`, `{"stream_options":{"include_usage":true},"stream":true,"messages":[]}`},
		{" { \"stream\" : true }", " {\"stream_options\":{\"include_usage\":true}, \"stream\" : true }"},
		{`{"stream":true,"stream_options":null}`, `{"stream":true,"stream_options":{"include_usage":true}}`},
		{`{"stream":true,"stream_options":{"include_usage":false}}`, `{"stream":true,"stream_options":{"include_usage":false}}`},
		{`{"stream":true,"stream_options":{"include_obfuscation":false}}`, `{"stream":true,"stream_options":{"include_obfuscation":false,"include_usage":true}}`},
	} {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(c.in), &fields); err != nil {
			t.Fatal(err)
		}
		got := string(includeUsage([]byte(c.in), fields))
		if got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.in, got, c.want)
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(got), &m); err != nil {
			t.Errorf("%s: not JSON: %v", got, err)
		}
	}
}

func TestTheTopLevelScannerFindsOnlyTopLevelKeys(t *testing.T) {
	body := `{"id":"x\"y","choices":[{"message":{"usage":{"prompt_tokens":1},"content":"{\"usage\": 2}"}}],` +
		`"nested":{"model":"inner"},"model" : "outer","n":12,"ok":true,"usage":{"prompt_tokens":7,"completion_tokens":3}}`
	for _, step := range []int{1, 2, 7, len(body)} {
		s := newTopLevel("usage", "model", "id", "n", "ok")
		for i := 0; i < len(body); i += step {
			s.write([]byte(body[i:min(i+step, len(body))]))
		}
		want := map[string]string{
			"usage": `{"prompt_tokens":7,"completion_tokens":3}`,
			"model": `"outer"`,
			"id":    `"x\"y"`,
			"n":     "12",
			"ok":    "true",
		}
		for k, v := range want {
			if got := string(s.values[k]); got != v {
				t.Errorf("step %d: %s = %s, want %s", step, k, got, v)
			}
		}
	}
}

func TestServerSentEventsAreSplitAcrossReads(t *testing.T) {
	stream := "event: a\r\ndata: {\"x\":\r\ndata: 1}\r\n\r\n: comment\n\ndata: two\n\ndata: tail"
	for _, step := range []int{1, 3, len(stream)} {
		var got []string
		s := sse{on: func(d []byte) { got = append(got, string(d)) }}
		for i := 0; i < len(stream); i += step {
			s.write([]byte(stream[i:min(i+step, len(stream))]))
		}
		s.flush()
		if strings.Join(got, "|") != "{\"x\":\n1}|two|tail" {
			t.Errorf("step %d: %q", step, got)
		}
	}
}
