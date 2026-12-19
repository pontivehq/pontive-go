package resourcefilter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"testing"
)

// The resource filter corpus (pontive-spec 60 D13, WP4's design). Its
// original is pontive-conformance's test/testdata/resource-filter-vectors.json,
// which runs every render on Postgres 16 and MySQL 8.4; this copy must stay
// byte-identical, and the pin fails if it changes without this test
// changing. internal/sqlitetest runs each case's SQLite render on its rows.
const corpusPin = "f3ca8c573b1bb0eda37f2f15405450496756019d4b430a0c3744747e928647bc"

type corpusRow struct {
	ID           string   `json:"id"`
	Organization *string  `json:"organization"`
	Ancestors    []string `json:"ancestors"`
}

func (r corpusRow) explainRow() ExplainRow {
	return ExplainRow(r)
}

type corpusOptions struct {
	Columns   map[string]string `json:"columns"`
	Hierarchy *struct {
		Table  string `json:"table"`
		ID     string `json:"id"`
		Parent string `json:"parent"`
		Type   string `json:"type"`
	} `json:"hierarchy"`
	Actions     [][2]string `json:"actions"`
	ParamStart  int         `json:"param_start"`
	ExpandLists bool        `json:"expand_lists"`
}

type corpusRender struct {
	Dialect     string          `json:"dialect"`
	ParamStart  int             `json:"param_start"`
	ExpandLists bool            `json:"expand_lists"`
	Select      string          `json:"select"`
	Where       string          `json:"where"`
	Params      json.RawMessage `json:"params"`
}

type corpusCase struct {
	Name    string          `json:"name"`
	Answer  json.RawMessage `json:"answer"`
	Options corpusOptions   `json:"options"`
	Rows    []corpusRow     `json:"rows"`
	Renders []corpusRender  `json:"renders"`
	Expect  struct {
		Explain        map[string]json.RawMessage            `json:"explain"`
		ExplainActions map[string]map[string]json.RawMessage `json:"explain_actions"`
	} `json:"expect"`
}

type corpusRefusal struct {
	Name       string          `json:"name"`
	Error      string          `json:"error"`
	Answer     json.RawMessage `json:"answer"`
	Dialect    string          `json:"dialect"`
	Options    *corpusOptions  `json:"options"`
	ExplainRow json.RawMessage `json:"explain_row"`
	Action     *string         `json:"action"`
}

func readCorpus(t *testing.T) (raw []byte, cases []corpusCase, refusals []corpusRefusal) {
	t.Helper()
	raw, err := os.ReadFile("testdata/resource-filter-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Cases    []corpusCase    `json:"cases"`
		Refusals []corpusRefusal `json:"refusals"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	return raw, corpus.Cases, corpus.Refusals
}

// sqlOptions are the corpus's options as SQLOptions, a render's param_start
// and expand_lists over the case's. A column key SQLOptions has no field for
// is returned instead: Go's Columns cannot hold one.
func (o corpusOptions) sqlOptions(dialect string, paramStart int, expandLists bool) (SQLOptions, string) {
	opts := SQLOptions{Dialect: Dialect(dialect), ParamStart: o.ParamStart, ExpandLists: o.ExpandLists || expandLists}
	if paramStart != 0 {
		opts.ParamStart = paramStart
	}
	for key, col := range o.Columns {
		switch key {
		case "id":
			opts.Columns.ID = col
		case "organization":
			opts.Columns.Organization = col
		case "ancestors":
			opts.Columns.Ancestors = col
		case "parent":
			opts.Columns.Parent = col
		default:
			return SQLOptions{}, key
		}
	}
	if h := o.Hierarchy; h != nil {
		opts.Hierarchy = &Hierarchy{Table: h.Table, ID: h.ID, Parent: h.Parent, Type: h.Type}
	}
	for _, a := range o.Actions {
		opts.Actions = append(opts.Actions, ActionColumn{Action: a[0], Alias: a[1]})
	}
	return opts, ""
}

// asJSON is v as JSON decodes it, for comparing values whatever their Go
// types.
func asJSON(t *testing.T, v any) any {
	t.Helper()
	raw, ok := v.(json.RawMessage)
	if !ok {
		var err error
		if raw, err = json.Marshal(v); err != nil {
			t.Fatal(err)
		}
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// explanationJSON is an expected explanation as an [Explanation] marshals:
// an entry's include_self false and empty roles are left out, as a Go Entry
// cannot tell them from absent.
func explanationJSON(t *testing.T, raw json.RawMessage) any {
	t.Helper()
	v := asJSON(t, raw)
	if m, ok := v.(map[string]any); ok {
		if e, ok := m["entry"].(map[string]any); ok {
			if e["include_self"] == false {
				delete(e, "include_self")
			}
			if roles, ok := e["roles"].([]any); ok && len(roles) == 0 {
				delete(e, "roles")
			}
		}
	}
	return v
}

func TestCorpusIsThePinnedCopy(t *testing.T) {
	raw, _, _ := readCorpus(t)
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != corpusPin {
		t.Fatalf("testdata/resource-filter-vectors.json is %s, want %s: copy it from pontive-conformance byte for byte", got, corpusPin)
	}
}

func TestCorpusRenders(t *testing.T) {
	_, cases, _ := readCorpus(t)
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			f, err := Parse(c.Answer)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range c.Renders {
				name := r.Dialect
				if r.ParamStart != 0 {
					name += fmt.Sprintf(" from $%d", r.ParamStart)
				}
				if r.ExpandLists {
					name += " expanded"
				}
				opts, unknown := c.Options.sqlOptions(r.Dialect, r.ParamStart, r.ExpandLists)
				if unknown != "" {
					t.Fatalf("%s: unknown column %s", name, unknown)
				}
				got, err := f.SQL(opts)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if got.Select != r.Select {
					t.Errorf("%s: select\n got %s\nwant %s", name, got.Select, r.Select)
				}
				if got.Where != r.Where {
					t.Errorf("%s: where\n got %s\nwant %s", name, got.Where, r.Where)
				}
				if g, w := asJSON(t, got.Params), asJSON(t, r.Params); !reflect.DeepEqual(g, w) {
					t.Errorf("%s: params\n got %#v\nwant %#v", name, g, w)
				}
			}
		})
	}
}

func TestCorpusExplains(t *testing.T) {
	_, cases, _ := readCorpus(t)
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			f, err := Parse(c.Answer)
			if err != nil {
				t.Fatal(err)
			}
			check := func(label string, got *Explanation, err error, want json.RawMessage) {
				t.Helper()
				if err != nil {
					t.Errorf("%s: %v", label, err)
					return
				}
				if want == nil {
					t.Errorf("%s: no expected explanation", label)
					return
				}
				if g, w := asJSON(t, got), explanationJSON(t, want); !reflect.DeepEqual(g, w) {
					t.Errorf("%s: got %v, want %v", label, g, w)
				}
			}
			for _, row := range c.Rows {
				got, err := f.Explain(row.explainRow())
				check(row.ID, got, err, c.Expect.Explain[row.ID])
			}
			for action, rows := range c.Expect.ExplainActions {
				for _, row := range c.Rows {
					got, err := f.Explain(row.explainRow(), action)
					check(action+" "+row.ID, got, err, rows[row.ID])
				}
			}
		})
	}
}

func TestCorpusRefusals(t *testing.T) {
	_, _, refusals := readCorpus(t)
	for _, r := range refusals {
		t.Run(r.Name, func(t *testing.T) {
			f, err := Parse(r.Answer)
			if err == nil && r.Options != nil {
				opts, unknown := r.Options.sqlOptions(r.Dialect, 0, false)
				if unknown != "" {
					// Columns has no field for it, so Go refuses it when it
					// compiles: there is nothing to render.
					if r.Error != CodeInvalidOption {
						t.Fatalf("an unknown column %s is refused as %s, which Go cannot say", unknown, r.Error)
					}
					t.Logf("an unknown column, %s, cannot be written in Columns", unknown)
					return
				}
				_, err = f.SQL(opts)
			}
			if err == nil && r.ExplainRow != nil {
				var action []string
				if r.Action != nil {
					action = append(action, *r.Action)
				}
				// The row is read as a caller decoding it from JSON would: a
				// string of ancestors is refused there, as Go cannot hold one.
				var row ExplainRow
				if err = json.Unmarshal(r.ExplainRow, &row); err == nil {
					_, err = f.Explain(row, action...)
				}
			}
			var rfErr *Error
			if !errors.As(err, &rfErr) {
				t.Fatalf("got %v, want an *Error %s", err, r.Error)
			}
			if rfErr.Code != r.Error {
				t.Fatalf("got %s (%v), want %s", rfErr.Code, rfErr, r.Error)
			}
		})
	}
}
