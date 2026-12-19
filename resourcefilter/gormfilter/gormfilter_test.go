package gormfilter_test

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/pontivehq/pontive-go/resourcefilter"
	"github.com/pontivehq/pontive-go/resourcefilter/gormfilter"
)

// fakeDB records the calls a scope makes, as *gorm.DB would take them.
// internal/gormtest runs the scopes on GORM itself.
type fakeDB struct {
	name  string
	calls []call
	errs  []error
}

type call struct {
	method string
	query  any
	args   []any
}

func (db *fakeDB) Name() string { return db.name }

func (db *fakeDB) Where(query any, args ...any) *fakeDB {
	db.calls = append(db.calls, call{"Where", query, args})
	return db
}

func (db *fakeDB) Select(query any, args ...any) *fakeDB {
	db.calls = append(db.calls, call{"Select", query, args})
	return db
}

func (db *fakeDB) AddError(err error) error {
	db.errs = append(db.errs, err)
	return err
}

const alice = `{
	"kind": "conditional",
	"conditions": {
		"subtrees": [{"type": "folder", "external_id": "fin", "include_self": false, "roles": ["editor"]}],
		"resources": [{"type": "doc", "external_id": "doc-4", "roles": ["viewer"]}]
	},
	"more_actions": {
		"doc:update": {"kind": "conditional", "conditions": {"subtrees": [{"type": "folder", "external_id": "fin", "include_self": false}]}},
		"doc:delete": {"kind": "none"}
	}
}`

func parse(t *testing.T, body string) *resourcefilter.ResourceFilter {
	t.Helper()
	f, err := resourcefilter.Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

var (
	columns = resourcefilter.Columns{ID: "docs.id", Organization: "docs.org_id", Ancestors: "docs.ancestor_ids"}
	actions = []resourcefilter.ActionColumn{{Action: "doc:update", Alias: "can_update"}, {Action: "doc:delete", Alias: "can_delete"}}
)

func TestScopesRenderForTheQuerysDatabase(t *testing.T) {
	f := parse(t, alice)
	opts := gormfilter.Options{Columns: columns, Actions: actions}
	for _, c := range []struct {
		name   string
		where  call
		selekt call
	}{
		{
			"postgres",
			call{"Where", "(docs.ancestor_ids && ? OR docs.id = ANY(?))", []any{resourcefilter.TextArray{"folder:fin"}, resourcefilter.TextArray{"doc-4"}}},
			call{"Select", "docs.*, (docs.ancestor_ids && ?) IS TRUE AS can_update, (1=0) AS can_delete", []any{resourcefilter.TextArray{"folder:fin"}}},
		},
		{
			"mysql",
			call{"Where", "(JSON_OVERLAPS(docs.ancestor_ids, ?) OR docs.id IN (?))", []any{`["folder:fin"]`, "doc-4"}},
			call{"Select", "docs.*, (JSON_OVERLAPS(docs.ancestor_ids, ?)) IS TRUE AS can_update, (1=0) AS can_delete", []any{`["folder:fin"]`}},
		},
		{
			"sqlite",
			call{"Where", "(EXISTS (SELECT 1 FROM json_each(docs.ancestor_ids) WHERE value IN (?)) OR docs.id IN (?))", []any{"folder:fin", "doc-4"}},
			call{"Select", "docs.*, (EXISTS (SELECT 1 FROM json_each(docs.ancestor_ids) WHERE value IN (?))) IS TRUE AS can_update, (1=0) AS can_delete", []any{"folder:fin"}},
		},
	} {
		db := &fakeDB{name: c.name}
		gormfilter.Where[*fakeDB](f, opts)(db)
		gormfilter.Select[*fakeDB](f, opts, "docs.*")(db)
		if len(db.errs) > 0 {
			t.Fatalf("%s: %v", c.name, db.errs)
		}
		if want := []call{c.where, c.selekt}; !reflect.DeepEqual(db.calls, want) {
			t.Errorf("%s:\n got %#v\nwant %#v", c.name, db.calls, want)
		}
		// A []string would be expanded by GORM, or written into the SQL's
		// text by its Select: every list is a TextArray.
		for _, cl := range db.calls {
			for _, a := range cl.args {
				if _, ok := a.([]string); ok {
					t.Errorf("%s: %s binds a []string", c.name, cl.method)
				}
			}
		}
	}
}

func TestSelectColumns(t *testing.T) {
	f := parse(t, alice)
	for _, c := range []struct {
		name    string
		opts    gormfilter.Options
		columns []string
		want    []call
	}{
		{"several columns", gormfilter.Options{Columns: columns, Actions: actions[:1]}, []string{"docs.id", "docs.title"},
			[]call{{"Select", "docs.id, docs.title, (EXISTS (SELECT 1 FROM json_each(docs.ancestor_ids) WHERE value IN (?))) IS TRUE AS can_update", []any{"folder:fin"}}}},
		{"the action columns alone", gormfilter.Options{Columns: columns, Actions: actions[1:]}, nil,
			[]call{{"Select", "(1=0) AS can_delete", []any{}}}},
		{"no actions", gormfilter.Options{Columns: columns}, []string{"docs.*"},
			[]call{{"Select", "docs.*", []any{}}}},
		{"nothing to select", gormfilter.Options{Columns: columns}, nil, nil},
	} {
		db := &fakeDB{name: "sqlite"}
		gormfilter.Select[*fakeDB](f, c.opts, c.columns...)(db)
		if len(db.errs) > 0 {
			t.Fatalf("%s: %v", c.name, db.errs)
		}
		if !reflect.DeepEqual(db.calls, c.want) {
			t.Errorf("%s:\n got %#v\nwant %#v", c.name, db.calls, c.want)
		}
	}

	// The caller's columns are never written to.
	cols := make([]string, 1, 4)
	cols[0] = "docs.*"
	db := &fakeDB{name: "sqlite"}
	gormfilter.Select[*fakeDB](f, gormfilter.Options{Columns: columns, Actions: actions}, cols...)(db)
	if cols[:2][1] != "" {
		t.Fatalf("Select wrote %q past the caller's columns", cols[:2][1])
	}
}

// A filter that cannot be applied fails the query: the *resourcefilter.Error
// with AddError, and 1=0, never the filter's condition left out.
func TestRefusalsFailTheQuery(t *testing.T) {
	f := parse(t, alice)
	for _, c := range []struct {
		name, dialect, code, field string
		f                          *resourcefilter.ResourceFilter
		opts                       gormfilter.Options
	}{
		{"another database", "sqlserver", resourcefilter.CodeInvalidOption, "Dialect", f, gormfilter.Options{Columns: columns}},
		{"no dialector name", "", resourcefilter.CodeInvalidOption, "Dialect", f, gormfilter.Options{Columns: columns}},
		{"no filter", "postgres", resourcefilter.CodeInvalidOption, "filter", nil, gormfilter.Options{Columns: columns}},
		{"no ancestors column for a subtree", "postgres", resourcefilter.CodeMissingColumn, "Columns.Ancestors", f,
			gormfilter.Options{Columns: resourcefilter.Columns{ID: "docs.id"}}},
		{"no id column for a resource", "mysql", resourcefilter.CodeMissingColumn, "Columns.ID", f,
			gormfilter.Options{Columns: resourcefilter.Columns{Ancestors: "docs.ancestor_ids"}}},
		{"an action not asked", "sqlite", resourcefilter.CodeUnknownAction, "doc:share", f,
			gormfilter.Options{Columns: columns, Actions: []resourcefilter.ActionColumn{{Action: "doc:share", Alias: "can_share"}}}},
		{"an action without an alias", "sqlite", resourcefilter.CodeInvalidOption, "Actions[0].Alias", f,
			gormfilter.Options{Columns: columns, Actions: []resourcefilter.ActionColumn{{Action: "doc:update"}}}},
		{"a subtree of a type the hierarchy does not hold", "postgres", resourcefilter.CodeUnmappedType, "conditions.subtrees[0]", f,
			gormfilter.Options{
				Columns:   resourcefilter.Columns{ID: "docs.id", Parent: "docs.parent_id"},
				Hierarchy: &resourcefilter.Hierarchy{Table: "projects", ID: "id", Parent: "parent_id", Type: "project"},
			}},
	} {
		for scope, apply := range map[string]func(*fakeDB) *fakeDB{
			"Where":  gormfilter.Where[*fakeDB](c.f, c.opts),
			"Select": gormfilter.Select[*fakeDB](c.f, c.opts, "docs.*"),
		} {
			db := &fakeDB{name: c.dialect}
			apply(db)
			if len(db.errs) != 1 {
				t.Fatalf("%s, %s: errors %v", c.name, scope, db.errs)
			}
			var rfErr *resourcefilter.Error
			if !errors.As(db.errs[0], &rfErr) || rfErr.Code != c.code || rfErr.Field != c.field {
				t.Errorf("%s, %s: got %v (%+v), want %s at %s", c.name, scope, db.errs[0], rfErr, c.code, c.field)
			}
			if want := []call{{"Where", "1=0", nil}}; !reflect.DeepEqual(db.calls, want) {
				t.Errorf("%s, %s: calls %#v, want only 1=0", c.name, scope, db.calls)
			}
		}
	}
}

// The scopes render when the query runs, so one scope serves many queries.
func TestScopesAreReusable(t *testing.T) {
	where := gormfilter.Where[*fakeDB](parse(t, `{"kind":"all","suspended_organizations":[{"type":"org","id":"org_9"}]}`),
		gormfilter.Options{Columns: columns})
	for _, name := range []string{"postgres", "mysql"} {
		db := &fakeDB{name: name}
		where(db)
		if len(db.calls) != 1 || !strings.HasPrefix(db.calls[0].query.(string), "(docs.org_id IS NULL OR ") {
			t.Errorf("%s: %#v", name, db.calls)
		}
	}
}
