package gormtest

import (
	"fmt"
	"slices"
	"testing"

	"gorm.io/gorm"

	"github.com/pontivehq/pontive-go/resourcefilter"
	"github.com/pontivehq/pontive-go/resourcefilter/gormfilter"
)

// Doc is a customer's model: soft delete, and the action columns as
// read-only fields that are no column of the table.
type Doc struct {
	ID        string `gorm:"primaryKey"`
	OrgID     *string
	ParentID  *string
	DeletedAt gorm.DeletedAt
	CanUpdate bool `gorm:"->;-:migration"`
	CanDelete bool `gorm:"->;-:migration"`
}

func (Doc) TableName() string { return "docs" }

func (d Doc) String() string {
	return fmt.Sprintf("%s(update=%v,delete=%v)", d.ID, d.CanUpdate, d.CanDelete)
}

// filterFor is an answer of Alice's shape: read under a folder and one doc,
// update under the folder, delete nothing.
func filterFor(t *testing.T, folder, doc string) *resourcefilter.ResourceFilter {
	t.Helper()
	f, err := resourcefilter.Parse(fmt.Appendf(nil, `{
		"kind": "conditional",
		"conditions": {
			"subtrees": [{"type": "folder", "external_id": %[1]q, "include_self": false}],
			"resources": [{"type": "doc", "external_id": %[2]q}]
		},
		"more_actions": {
			"doc:update": {"kind": "conditional", "conditions": {"subtrees": [{"type": "folder", "external_id": %[1]q, "include_self": false}]}},
			"doc:delete": {"kind": "none"}
		}
	}`, folder, doc))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// TestRealisticQuery is a list page as an app writes it: the model with
// soft delete, prepared statements, the caller's own condition before the
// filter, a count with the Where scope alone, then a page with the action
// columns, ordered, limited and offset, the flags scanned into bools.
func TestRealisticQuery(t *testing.T) {
	var alice *corpusCase
	for _, c := range readCorpus(t) {
		if c.Name == "a subtree, a resource and two more actions" {
			alice = &c
		}
	}
	if alice == nil {
		t.Fatal("the corpus has no Alice")
	}
	ddl := map[resourcefilter.Dialect]string{
		resourcefilter.Postgres: "CREATE TABLE docs (id text PRIMARY KEY, org_id text, ancestor_ids text[], parent_id text, deleted_at timestamptz)",
		resourcefilter.MySQL: "CREATE TABLE docs (id VARCHAR(64) COLLATE utf8mb4_bin PRIMARY KEY, org_id VARCHAR(64) COLLATE utf8mb4_bin, " +
			"ancestor_ids JSON, parent_id VARCHAR(64) COLLATE utf8mb4_bin, deleted_at DATETIME(3) NULL)",
		resourcefilter.SQLite: "CREATE TABLE docs (id TEXT PRIMARY KEY, org_id TEXT, ancestor_ids TEXT, parent_id TEXT, deleted_at DATETIME)",
	}
	opts := gormfilter.Options{
		Columns: resourcefilter.Columns{ID: "docs.id", Organization: "docs.org_id", Ancestors: "docs.ancestor_ids"},
		Actions: []resourcefilter.ActionColumn{{Action: "doc:update", Alias: "can_update"}, {Action: "doc:delete", Alias: "can_delete"}},
	}

	for _, d := range databases(t) {
		t.Run(d.name, func(t *testing.T) {
			exec(t, d.db, "DROP TABLE IF EXISTS docs")
			exec(t, d.db, ddl[d.dialect])
			for _, r := range alice.Rows {
				exec(t, d.db, "INSERT INTO docs (id, org_id, ancestor_ids, parent_id) VALUES (?, ?, ?, ?)",
					r.ID, nullable(r.Organization), ancestors(t, d.dialect, r.Ancestors), nullable(r.Parent))
			}
			if err := d.db.Delete(&Doc{ID: "doc-3"}).Error; err != nil { // soft delete
				t.Fatal(err)
			}
			db := d.db.Session(&gorm.Session{PrepareStmt: true})

			// Alice may read doc-1 to doc-4; doc-3 is deleted and the caller
			// leaves out doc-2.
			alice := filterFor(t, "fin", "doc-4")
			list := func(f *resourcefilter.ResourceFilter) *gorm.DB {
				return db.Model(&Doc{}).Where("docs.id <> ?", "doc-2").
					Scopes(gormfilter.Select[*gorm.DB](f, opts, "docs.*"), gormfilter.Where[*gorm.DB](f, opts))
			}

			var total int64
			if err := db.Model(&Doc{}).Where("docs.id <> ?", "doc-2").
				Scopes(gormfilter.Where[*gorm.DB](alice, opts)).
				Count(&total).Error; err != nil {
				t.Fatal(err)
			}
			if total != 2 {
				t.Errorf("count %d, want 2", total)
			}

			var docs []Doc
			if err := list(alice).Order("docs.id").Find(&docs).Error; err != nil {
				t.Fatal(err)
			}
			want := []Doc{{ID: "doc-1", CanUpdate: true}, {ID: "doc-4"}}
			if got := flagsOf(docs); !slices.Equal(got, flagsOf(want)) {
				t.Errorf("docs %v, want %v", got, flagsOf(want))
			}

			var page []Doc
			if err := list(alice).Order("docs.id").Limit(1).Offset(1).Find(&page).Error; err != nil {
				t.Fatal(err)
			}
			if got := flagsOf(page); !slices.Equal(got, []string{"doc-4(update=false,delete=false)"}) {
				t.Errorf("page %v, want doc-4", got)
			}

			// Another filter of the same shape, on the same prepared
			// statement, gets its own rows.
			bob := filterFor(t, "mkt", "doc-5")
			var bobs []Doc
			if err := list(bob).Order("docs.id").Find(&bobs).Error; err != nil {
				t.Fatal(err)
			}
			if got, want := flagsOf(bobs), flagsOf([]Doc{{ID: "doc-4", CanUpdate: true}, {ID: "doc-5"}}); !slices.Equal(got, want) {
				t.Errorf("Bob's docs %v, want %v", got, want)
			}
			docs = nil
			if err := list(alice).Order("docs.id").Find(&docs).Error; err != nil {
				t.Fatal(err)
			}
			if got := flagsOf(docs); !slices.Equal(got, flagsOf(want)) {
				t.Errorf("Alice's docs after Bob's %v, want %v", got, flagsOf(want))
			}
		})
	}
}

func flagsOf(docs []Doc) []string {
	out := make([]string, len(docs))
	for i, d := range docs {
		out[i] = d.String()
	}
	return out
}
