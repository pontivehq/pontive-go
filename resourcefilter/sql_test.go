package resourcefilter

import (
	"errors"
	"testing"
)

func TestJSONArrayIsJavaScriptsJSONStringify(t *testing.T) {
	for _, c := range []struct {
		in   []string
		want string
	}{
		{nil, `[]`},
		{[]string{""}, `[""]`},
		{[]string{"a", "b"}, `["a","b"]`},
		{[]string{"x\"y\\z"}, `["x\"y\\z"]`},
		{[]string{"\b\f\n\r\t"}, `["\b\f\n\r\t"]`},
		{[]string{"\x00\x01\x1f\x7f"}, "[\"\\u0000\\u0001\\u001f\x7f\"]"},
		{[]string{"<&>", "été", "line\u2028sep\u2029"}, "[\"<&>\",\"été\",\"line\u2028sep\u2029\"]"},
		{[]string{"😀"}, `["😀"]`},
	} {
		if got := jsonArray(c.in); got != c.want {
			t.Errorf("jsonArray(%q) = %s, want %s", c.in, got, c.want)
		}
	}
}

func TestSQLOptionRefusals(t *testing.T) {
	f, err := Parse([]byte(alice))
	if err != nil {
		t.Fatal(err)
	}
	cols := Columns{ID: "d.id", Organization: "d.org_id", Ancestors: "d.ancestor_ids"}
	folders := &Hierarchy{Table: "folders", ID: "id", Parent: "parent_id", Type: "folder"}
	for _, c := range []struct {
		name, code, field string
		opts              SQLOptions
	}{
		{"no dialect", CodeInvalidOption, "Dialect", SQLOptions{Columns: cols}},
		{"a hierarchy without its table", CodeInvalidOption, "Hierarchy.Table",
			SQLOptions{Dialect: Postgres, Columns: Columns{ID: "d.id", Parent: "d.parent_id"}, Hierarchy: &Hierarchy{ID: "id", Parent: "parent_id", Type: "folder"}}},
		{"a hierarchy without its type", CodeInvalidOption, "Hierarchy.Type",
			SQLOptions{Dialect: Postgres, Columns: Columns{ID: "d.id", Parent: "d.parent_id"}, Hierarchy: &Hierarchy{Table: "folders", ID: "id", Parent: "parent_id"}}},
		{"a hierarchy without a parent column", CodeMissingColumn, "Columns.Parent",
			SQLOptions{Dialect: SQLite, Columns: Columns{ID: "d.id"}, Hierarchy: folders}},
		{"a negative param start", CodeInvalidOption, "ParamStart", SQLOptions{Dialect: Postgres, Columns: cols, ParamStart: -1}},
		{"expanded lists off Postgres", CodeInvalidOption, "ExpandLists", SQLOptions{Dialect: SQLite, Columns: cols, ExpandLists: true}},
		{"an action without an alias", CodeInvalidOption, "Actions[0].Alias",
			SQLOptions{Dialect: MySQL, Columns: cols, Actions: []ActionColumn{{Action: "doc:update"}}}},
		{"an alias checked before the action", CodeInvalidOption, "Actions[1].Alias",
			SQLOptions{Dialect: MySQL, Columns: cols, Actions: []ActionColumn{{Action: "doc:update", Alias: "can_update"}, {Action: "doc:share"}}}},
		{"an action not asked", CodeUnknownAction, "doc:share",
			SQLOptions{Dialect: MySQL, Columns: cols, Actions: []ActionColumn{{Action: "doc:share", Alias: "can_share"}}}},
		{"no id column for a resource", CodeMissingColumn, "Columns.ID",
			SQLOptions{Dialect: Postgres, Columns: Columns{Organization: "d.org_id", Ancestors: "d.ancestor_ids"}}},
	} {
		_, err := f.SQL(c.opts)
		var rfErr *Error
		if !errors.As(err, &rfErr) || rfErr.Code != c.code || rfErr.Field != c.field {
			t.Errorf("%s: got %v (%+v), want %s at %s", c.name, err, rfErr, c.code, c.field)
		}
	}
}

func TestExplainRefusals(t *testing.T) {
	f, err := Parse([]byte(alice))
	if err != nil {
		t.Fatal(err)
	}
	var rfErr *Error
	if _, err := f.Explain(ExplainRow{Ancestors: []string{}}); !errors.As(err, &rfErr) || rfErr.Code != CodeMissingColumn || rfErr.Field != "id" {
		t.Errorf("no id: %v", err)
	}
	if _, err := f.Explain(ExplainRow{ID: "doc-1", Ancestors: []string{}}, "doc:update", "doc:delete"); !errors.As(err, &rfErr) || rfErr.Code != CodeInvalidOption {
		t.Errorf("two actions: %v", err)
	}
	got, err := f.Explain(ExplainRow{ID: "doc-4", Ancestors: []string{}})
	if err != nil || got == nil || got.Matched != MatchResource || got.Entry.ExternalID != "doc-4" || got.Entry.Roles[0] != "viewer" {
		t.Errorf("doc-4: %+v, %v", got, err)
	}
	got.Entry.Roles[0] = "owner"
	if again, _ := f.Explain(ExplainRow{ID: "doc-4", Ancestors: []string{}}); again.Entry.Roles[0] != "viewer" {
		t.Error("an explanation shares its roles with the filter")
	}
}

func TestAccessorsReturnCopies(t *testing.T) {
	f, err := Parse([]byte(`{"kind":"all","suspended_organizations":[{"type":"org","id":"org_9"}],"via_descendant":[{"type":"folder","id":"res_1"}],"missing_external_id":2.0}`))
	if err != nil {
		t.Fatal(err)
	}
	f.SuspendedOrganizations()[0].ID = "org_1"
	f.ViaDescendant()[0].ID = "res_2"
	if f.SuspendedOrganizations()[0].ID != "org_9" || f.ViaDescendant()[0].ID != "res_1" || f.MissingExternalID() != 2 {
		t.Fatalf("got %+v %+v %d", f.SuspendedOrganizations(), f.ViaDescendant(), f.MissingExternalID())
	}
	c, err := Parse([]byte(alice))
	if err != nil {
		t.Fatal(err)
	}
	c.Conditions().Subtrees[0].Roles[0] = "owner"
	c.MoreActions()["doc:share"] = nil
	if c.Conditions().Subtrees[0].Roles[0] != "editor" || len(c.MoreActions()) != 1 {
		t.Fatal("an accessor shares the filter's own values")
	}
}

func TestParseRefusesWhatJavaScriptRefuses(t *testing.T) {
	for body, code := range map[string]string{
		`[]`:            CodeInvalidAnswer,
		`not json`:      CodeInvalidAnswer,
		`{"kind":null}`: CodeInvalidAnswer,
		`{"kind":"all","missing_external_id":1.5}`:                                                  CodeInvalidAnswer,
		`{"kind":"all","missing_external_id":-1}`:                                                   CodeInvalidAnswer,
		`{"kind":"all","missing_external_id":"2"}`:                                                  CodeInvalidAnswer,
		`{"kind":"none","reason":7}`:                                                                CodeInvalidAnswer,
		`{"kind":"conditional","conditions":[]}`:                                                    CodeInvalidAnswer,
		`{"kind":"conditional","conditions":{"any_organization":"yes"}}`:                            CodeInvalidAnswer,
		`{"kind":"conditional","conditions":{"subtrees":{}}}`:                                       CodeInvalidAnswer,
		`{"kind":"conditional","conditions":{"subtrees":[{"type":"","id":"res_1"}]}}`:               CodeInvalidAnswer,
		`{"kind":"conditional","conditions":{"subtrees":[{"type":"f","id":1}]}}`:                    CodeInvalidAnswer,
		`{"kind":"conditional","conditions":{"subtrees":[{"type":"f","id":"r","include_self":1}]}}`: CodeInvalidAnswer,
		`{"kind":"conditional","conditions":{"subtrees":[{"type":"f","id":"r","roles":[1]}]}}`:      CodeInvalidAnswer,
		`{"kind":"all","more_actions":[]}`:                                                          CodeInvalidAnswer,
		`{"kind":"all","more_actions":{"doc:update":{}}}`:                                           CodeInvalidAnswer,
		`{"kind":"all","more_actions":{"doc:update":{"kind":"x"}}}`:                                 CodeUnknownKind,
		// Every field is checked before the kind, and the kind before the conditions.
		`{"kind":"some","page_token":"x"}`:                            CodeUnknownField,
		`{"kind":"some","conditions":{"any_organization":"yes"}}`:     CodeUnknownKind,
		`{"kind":"none","conditions":{"resources":[{"type":"doc"}]}}`: CodeInvalidAnswer,
	} {
		_, err := Parse([]byte(body))
		var rfErr *Error
		if !errors.As(err, &rfErr) || rfErr.Code != code {
			t.Errorf("%s: got %v, want %s", body, err, code)
		}
	}

	// What JavaScript reads as absent: null, and "" for a name.
	f, err := Parse([]byte(`{"kind":"conditional","conditions":{"organizations":null,"any_organization":null,"subtrees":[{"type":"folder","id":"","external_id":"fin","include_self":null,"roles":null}]},"suspended_organizations":null,"missing_external_id":null,"reason":null,"more_actions":null}`))
	if err != nil {
		t.Fatal(err)
	}
	if s := f.Conditions().Subtrees; len(s) != 1 || s[0].ExternalID != "fin" || s[0].ID != "" || s[0].IncludeSelf || s[0].Roles != nil {
		t.Fatalf("got %+v", s)
	}
}
