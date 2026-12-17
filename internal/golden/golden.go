// Package golden holds the SDK's answers byte for byte: a test records each
// answer an HTTP handler writes, and compares the record with a file under
// testdata. Set PONTIVE_UPDATE_GOLDEN=1 to write the file instead.
package golden

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Recorder collects answers in the order they are added.
type Recorder struct {
	buf bytes.Buffer
}

// Add records one answer under name: its status, every header in order of
// name, the body's length and the body exactly as written.
func (r *Recorder) Add(name string, status int, header http.Header, body []byte) {
	fmt.Fprintf(&r.buf, "=== %s\nHTTP %d\n", name, status)
	keys := make([]string, 0, len(header))
	for k := range header {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		for _, v := range header[k] {
			fmt.Fprintf(&r.buf, "%s: %s\n", k, v)
		}
	}
	fmt.Fprintf(&r.buf, "Body-Bytes: %d\n\n", len(body))
	r.buf.Write(body)
	if len(body) == 0 || body[len(body)-1] != '\n' {
		r.buf.WriteByte('\n')
	}
	r.buf.WriteByte('\n')
}

// AddRecorded records what a handler wrote to rec.
func (r *Recorder) AddRecorded(name string, rec *httptest.ResponseRecorder) {
	r.Add(name, rec.Code, rec.Result().Header, rec.Body.Bytes())
}

// AddText records a line of text under name, such as a tool error's words.
func (r *Recorder) AddText(name, text string) {
	fmt.Fprintf(&r.buf, "=== %s\n%s\n\n", name, text)
}

// Check compares the record with testdata/file, or writes it there when
// PONTIVE_UPDATE_GOLDEN is 1.
func (r *Recorder) Check(t testing.TB, file string) {
	t.Helper()
	path := filepath.Join("testdata", file)
	got := r.buf.Bytes()
	if os.Getenv("PONTIVE_UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll("testdata", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path) //nolint:gosec // the test's own testdata file
	if err != nil {
		t.Fatalf("%v: run the test with PONTIVE_UPDATE_GOLDEN=1 to write it", err)
	}
	if bytes.Equal(got, want) {
		return
	}
	gotLines, wantLines := strings.Split(string(got), "\n"), strings.Split(string(want), "\n")
	for i := range max(len(gotLines), len(wantLines)) {
		var g, w string
		if i < len(gotLines) {
			g = gotLines[i]
		}
		if i < len(wantLines) {
			w = wantLines[i]
		}
		if g != w {
			t.Fatalf("%s differs at line %d:\n got: %q\nwant: %q", path, i+1, g, w)
		}
	}
	t.Fatalf("%s differs", path)
}
