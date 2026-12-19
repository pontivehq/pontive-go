package sqlitetest

import (
	"database/sql"
	"encoding/json"
	"os"
	"slices"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/pontivehq/pontive-go/resourcefilter"
)

// The corpus the resourcefilter package pins; its tests check the copy.
const corpusPath = "../../testdata/resource-filter-vectors.json"

type corpusCase struct {
	Name    string          `json:"name"`
	Answer  json.RawMessage `json:"answer"`
	Options struct {
		Columns   map[string]string `json:"columns"`
		Hierarchy *struct {
			Table  string `json:"table"`
			ID     string `json:"id"`
			Parent string `json:"parent"`
			Type   string `json:"type"`
		} `json:"hierarchy"`
		Actions [][2]string `json:"actions"`
	} `json:"options"`
	Rows []struct {
		ID           string   `json:"id"`
		Organization *string  `json:"organization"`
		Ancestors    []string `json:"ancestors"`
		Parent       *string  `json:"parent"`
	} `json:"rows"`
	Folders []struct {
		ID     string  `json:"id"`
		Parent *string `json:"parent"`
	} `json:"folders"`
	Expect struct {
		Admitted []string            `json:"admitted"`
		Flags    map[string][]string `json:"flags"`
	} `json:"expect"`
}

func (c *corpusCase) sqlOptions(t *testing.T) resourcefilter.SQLOptions {
	t.Helper()
	opts := resourcefilter.SQLOptions{Dialect: resourcefilter.SQLite}
	for key, col := range c.Options.Columns {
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
			t.Fatalf("unknown column %s", key)
		}
	}
	if h := c.Options.Hierarchy; h != nil {
		opts.Hierarchy = &resourcefilter.Hierarchy{Table: h.Table, ID: h.ID, Parent: h.Parent, Type: h.Type}
	}
	for _, a := range c.Options.Actions {
		opts.Actions = append(opts.Actions, resourcefilter.ActionColumn{Action: a[0], Alias: a[1]})
	}
	return opts
}

// TestCorpusAdmitsTheExpectedRows runs each case's SQLite render on its rows,
// SELECT d.id[, select] FROM docs d WHERE where, and checks the rows it
// admits and, for each action column, the admitted rows it is true for,
// each flag true or false, never NULL.
func TestCorpusAdmitsTheExpectedRows(t *testing.T) {
	raw, err := os.ReadFile(corpusPath)
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Cases []corpusCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus.Cases) == 0 {
		t.Fatal("the corpus has no cases")
	}
	for _, c := range corpus.Cases {
		t.Run(c.Name, func(t *testing.T) {
			f, err := resourcefilter.Parse(c.Answer)
			if err != nil {
				t.Fatal(err)
			}
			q, err := f.SQL(c.sqlOptions(t))
			if err != nil {
				t.Fatal(err)
			}

			db := open(t)
			for _, r := range c.Rows {
				// A null ancestors column is SQL NULL, not JSON null.
				var ancestors any
				if r.Ancestors != nil {
					raw, err := json.Marshal(r.Ancestors)
					if err != nil {
						t.Fatal(err)
					}
					ancestors = string(raw)
				}
				exec(t, db, "INSERT INTO docs VALUES (?, ?, ?, ?)", r.ID, r.Organization, ancestors, r.Parent)
			}
			for _, folder := range c.Folders {
				exec(t, db, "INSERT INTO folders VALUES (?, ?)", folder.ID, folder.Parent)
			}

			query := "SELECT d.id"
			if q.Select != "" {
				query += ", " + q.Select
			}
			query += " FROM docs d WHERE " + q.Where
			rows, err := db.Query(query, q.Params...)
			if err != nil {
				t.Fatalf("%s: %v", query, err)
			}
			defer rows.Close()

			aliases := make([]string, len(c.Options.Actions))
			for i, a := range c.Options.Actions {
				aliases[i] = a[1]
			}
			admitted := []string{}
			flagged := map[string][]string{}
			for rows.Next() {
				var id string
				flags := make([]sql.NullInt64, len(aliases))
				dest := []any{&id}
				for i := range flags {
					dest = append(dest, &flags[i])
				}
				if err := rows.Scan(dest...); err != nil {
					t.Fatal(err)
				}
				admitted = append(admitted, id)
				for i, alias := range aliases {
					// A flag is true or false, never NULL.
					if !flags[i].Valid || (flags[i].Int64 != 0 && flags[i].Int64 != 1) {
						t.Errorf("%s's %s is %v, not true or false", id, alias, flags[i])
					}
					if flags[i].Int64 == 1 {
						flagged[alias] = append(flagged[alias], id)
					}
				}
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}

			if !sameIDs(admitted, c.Expect.Admitted) {
				t.Errorf("admitted %v, want %v", admitted, c.Expect.Admitted)
			}
			for alias, want := range c.Expect.Flags {
				if !sameIDs(flagged[alias], want) {
					t.Errorf("%s: %v, want %v", alias, flagged[alias], want)
				}
			}
		})
	}
}

// open is an in-memory database with the corpus's tables, on one
// connection, since each connection to :memory: is a database of its own.
func open(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	exec(t, db, "CREATE TABLE docs (id TEXT, org_id TEXT, ancestor_ids TEXT, parent_id TEXT)")
	exec(t, db, "CREATE TABLE folders (id TEXT, parent_id TEXT)")
	return db
}

func exec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

func sameIDs(got, want []string) bool {
	got, want = slices.Clone(got), slices.Clone(want)
	slices.Sort(got)
	slices.Sort(want)
	return slices.Equal(got, want)
}
