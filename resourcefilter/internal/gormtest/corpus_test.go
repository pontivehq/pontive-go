package gormtest

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	gomysql "github.com/go-sql-driver/mysql"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/pontivehq/pontive-go/resourcefilter"
	"github.com/pontivehq/pontive-go/resourcefilter/gormfilter"
)

// The corpus the resourcefilter package pins; its tests check the copy.
const corpusPath = "../../testdata/resource-filter-vectors.json"

type corpusOptions struct {
	Columns   map[string]string `json:"columns"`
	Hierarchy *struct {
		Table  string `json:"table"`
		ID     string `json:"id"`
		Parent string `json:"parent"`
		Type   string `json:"type"`
	} `json:"hierarchy"`
	Actions    [][2]string `json:"actions"`
	ParamStart int         `json:"param_start"`
}

type corpusCase struct {
	Name    string          `json:"name"`
	Answer  json.RawMessage `json:"answer"`
	Options corpusOptions   `json:"options"`
	Rows    []corpusRow     `json:"rows"`
	Folders []struct {
		ID     string  `json:"id"`
		Parent *string `json:"parent"`
	} `json:"folders"`
	Expect struct {
		Admitted []string            `json:"admitted"`
		Flags    map[string][]string `json:"flags"`
	} `json:"expect"`
}

type corpusRow struct {
	ID           string   `json:"id"`
	Organization *string  `json:"organization"`
	Ancestors    []string `json:"ancestors"`
	Parent       *string  `json:"parent"`
}

// corpusRefusal is a refusal of the corpus: with Options, of a render.
type corpusRefusal struct {
	Name    string          `json:"name"`
	Error   string          `json:"error"`
	Answer  json.RawMessage `json:"answer"`
	Dialect string          `json:"dialect"`
	Options *corpusOptions  `json:"options"`
}

func readCorpus(t *testing.T) []corpusCase {
	t.Helper()
	cases, _ := readAll(t)
	return cases
}

func readAll(t *testing.T) ([]corpusCase, []corpusRefusal) {
	t.Helper()
	raw, err := os.ReadFile(corpusPath)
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
	if len(corpus.Cases) == 0 || len(corpus.Refusals) == 0 {
		t.Fatal("the corpus has no cases or no refusals")
	}
	return corpus.Cases, corpus.Refusals
}

func (c *corpusCase) filter(t *testing.T) *resourcefilter.ResourceFilter {
	t.Helper()
	f, err := resourcefilter.Parse(c.Answer)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// options are the case's options as gormfilter.Options.
func (c *corpusCase) options(t *testing.T) gormfilter.Options {
	t.Helper()
	opts, unknown := c.Options.gorm()
	if unknown != "" {
		t.Fatalf("unknown column %s", unknown)
	}
	return opts
}

// gorm is o as gormfilter.Options. A column key Columns has no field for is
// returned instead: Go's Columns cannot hold one.
func (o *corpusOptions) gorm() (opts gormfilter.Options, unknown string) {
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
			return gormfilter.Options{}, key
		}
	}
	if h := o.Hierarchy; h != nil {
		opts.Hierarchy = &resourcefilter.Hierarchy{Table: h.Table, ID: h.ID, Parent: h.Parent, Type: h.Type}
	}
	for _, a := range o.Actions {
		opts.Actions = append(opts.Actions, resourcefilter.ActionColumn{Action: a[0], Alias: a[1]})
	}
	return opts, ""
}

// sqlOptions are the case's options for the SQL helper in dialect d.
func (c *corpusCase) sqlOptions(t *testing.T, d resourcefilter.Dialect) resourcefilter.SQLOptions {
	t.Helper()
	o := c.options(t)
	return resourcefilter.SQLOptions{Dialect: d, Columns: o.Columns, Hierarchy: o.Hierarchy, Actions: o.Actions}
}

func (c *corpusCase) aliases() []string {
	out := make([]string, len(c.Options.Actions))
	for i, a := range c.Options.Actions {
		out[i] = a[1]
	}
	return out
}

// database is a database the corpus runs on, opened through GORM.
type database struct {
	name    string
	dialect resourcefilter.Dialect
	db      *gorm.DB
}

// quiet is a config that logs nothing, one per gorm.Open, which keeps its
// dialector in it.
func quiet() *gorm.Config {
	return &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)}
}

// sqliteDB is SQLite in memory, pure Go, on one connection, since each
// connection to :memory: is a database of its own.
func sqliteDB(t *testing.T) database {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), quiet())
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })
	return database{"sqlite", resourcefilter.SQLite, db}
}

// enabled says whether Postgres and MySQL run: RESOURCE_FILTERS=1, with
// POSTGRES_URL and MYSQL_URL, as pontive-conformance's runner takes them.
func enabled(t *testing.T) bool {
	t.Helper()
	if os.Getenv("RESOURCE_FILTERS") != "1" {
		return false
	}
	for _, name := range []string{"POSTGRES_URL", "MYSQL_URL"} {
		if os.Getenv(name) == "" {
			t.Fatalf("RESOURCE_FILTERS=1 needs %s", name)
		}
	}
	return true
}

func postgresDB(t *testing.T, name string, cfg postgres.Config) database {
	t.Helper()
	cfg.DSN = os.Getenv("POSTGRES_URL")
	db, err := gorm.Open(postgres.New(cfg), quiet())
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	return database{name, resourcefilter.Postgres, db}
}

// mysqlConfig is MYSQL_URL, mysql://user:password@host:port/database, as
// the MySQL driver's config. MySQL 8.4 signs in over TLS; a test
// database's certificate is its own.
func mysqlConfig(t *testing.T) *gomysql.Config {
	t.Helper()
	u, err := url.Parse(os.Getenv("MYSQL_URL"))
	if err != nil || u.Scheme != "mysql" {
		t.Fatalf("MYSQL_URL is mysql://user:password@host:port/database: %v", err)
	}
	cfg := gomysql.NewConfig()
	cfg.User = u.User.Username()
	cfg.Passwd, _ = u.User.Password()
	cfg.Net = "tcp"
	cfg.Addr = u.Host
	cfg.DBName = strings.TrimPrefix(u.Path, "/")
	cfg.TLSConfig = "skip-verify"
	cfg.ParseTime = true
	return cfg
}

func mysqlDB(t *testing.T) database {
	t.Helper()
	db, err := gorm.Open(mysql.New(mysql.Config{DSNConfig: mysqlConfig(t)}), quiet())
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	return database{"mysql", resourcefilter.MySQL, db}
}

// databases are SQLite, and with RESOURCE_FILTERS=1 Postgres through GORM's
// pgx (extended and simple protocol) and lib/pq, and MySQL.
func databases(t *testing.T) []database {
	t.Helper()
	dbs := []database{sqliteDB(t)}
	if !enabled(t) {
		t.Log("Postgres and MySQL skipped: RESOURCE_FILTERS=1 runs them, with POSTGRES_URL and MYSQL_URL")
		return dbs
	}
	return append(dbs,
		postgresDB(t, "postgres (pgx)", postgres.Config{}),
		postgresDB(t, "postgres (pgx, simple protocol)", postgres.Config{PreferSimpleProtocol: true}),
		postgresDB(t, "postgres (pq)", postgres.Config{DriverName: "postgres"}),
		mysqlDB(t),
	)
}

// load makes the corpus's tables, docs and folders, holding c's rows. In
// MySQL the id columns are utf8mb4_bin, compared as stored, as the README
// tells a copy keyed by ids to be; a NULL ancestors column is SQL NULL, not
// JSON null.
func load(t *testing.T, db *gorm.DB, d resourcefilter.Dialect, c *corpusCase) {
	t.Helper()
	ddl := map[resourcefilter.Dialect][]string{
		resourcefilter.Postgres: {
			"CREATE TABLE docs (id text, org_id text, ancestor_ids text[], parent_id text)",
			"CREATE TABLE folders (id text, parent_id text)",
		},
		resourcefilter.MySQL: {
			"CREATE TABLE docs (id VARCHAR(64) COLLATE utf8mb4_bin, org_id VARCHAR(64) COLLATE utf8mb4_bin, ancestor_ids JSON, parent_id VARCHAR(64) COLLATE utf8mb4_bin)",
			"CREATE TABLE folders (id VARCHAR(64) COLLATE utf8mb4_bin, parent_id VARCHAR(64) COLLATE utf8mb4_bin)",
		},
		resourcefilter.SQLite: {
			"CREATE TABLE docs (id TEXT, org_id TEXT, ancestor_ids TEXT, parent_id TEXT)",
			"CREATE TABLE folders (id TEXT, parent_id TEXT)",
		},
	}[d]
	exec(t, db, "DROP TABLE IF EXISTS docs")
	exec(t, db, "DROP TABLE IF EXISTS folders")
	for _, stmt := range ddl {
		exec(t, db, stmt)
	}
	for _, r := range c.Rows {
		exec(t, db, "INSERT INTO docs VALUES (?, ?, ?, ?)", r.ID, nullable(r.Organization), ancestors(t, d, r.Ancestors), nullable(r.Parent))
	}
	for _, f := range c.Folders {
		exec(t, db, "INSERT INTO folders VALUES (?, ?)", f.ID, nullable(f.Parent))
	}
}

func ancestors(t *testing.T, d resourcefilter.Dialect, list []string) any {
	t.Helper()
	switch {
	case list == nil:
		return nil
	case d == resourcefilter.Postgres:
		return resourcefilter.TextArray(list)
	}
	raw, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func nullable(s *string) any {
	if s == nil {
		return nil
	}
	return *s
}

func exec(t *testing.T, db *gorm.DB, query string, args ...any) {
	t.Helper()
	if err := db.Exec(query, args...).Error; err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// outcome reads rows of id then one flag per alias: the admitted ids and,
// per alias, the admitted ids whose flag is true. A flag is true or false,
// never NULL.
func outcome(t *testing.T, rows *sql.Rows, aliases []string) (admitted []string, flagged map[string][]string) {
	t.Helper()
	defer func() { _ = rows.Close() }()
	admitted, flagged = []string{}, map[string][]string{}
	for rows.Next() {
		var id string
		flags := make([]sql.NullBool, len(aliases))
		dest := []any{&id}
		for i := range flags {
			dest = append(dest, &flags[i])
		}
		if err := rows.Scan(dest...); err != nil {
			t.Fatal(err)
		}
		admitted = append(admitted, id)
		for i, alias := range aliases {
			if !flags[i].Valid {
				t.Errorf("%s's %s is NULL, not true or false", id, alias)
			}
			if flags[i].Bool {
				flagged[alias] = append(flagged[alias], id)
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return admitted, flagged
}

func (c *corpusCase) check(t *testing.T, admitted []string, flagged map[string][]string) {
	t.Helper()
	if !sameIDs(admitted, c.Expect.Admitted) {
		t.Errorf("admitted %v, want %v", admitted, c.Expect.Admitted)
	}
	for alias, want := range c.Expect.Flags {
		if !sameIDs(flagged[alias], want) {
			t.Errorf("%s: %v, want %v", alias, flagged[alias], want)
		}
	}
}

func sameIDs(got, want []string) bool {
	got, want = slices.Clone(got), slices.Clone(want)
	slices.Sort(got)
	slices.Sort(want)
	return slices.Equal(got, want)
}

// TestCorpusThroughGORM runs every case through the scopes,
// db.Table("docs d").Where(caller's own).Scopes(Select, Where), and checks
// the rows admitted and each flag. The caller's own condition, before ours
// and with its own ?, admits every row: it proves GORM numbers ours after
// it, the select's first.
func TestCorpusThroughGORM(t *testing.T) {
	cases := readCorpus(t)
	for _, d := range databases(t) {
		t.Run(d.name, func(t *testing.T) {
			ran := 0
			for _, c := range cases {
				t.Run(c.Name, func(t *testing.T) {
					load(t, d.db, d.dialect, &c)
					f, opts := c.filter(t), c.options(t)
					rows, err := d.db.Table("docs d").
						Where("d.id <> ?", "pontive-no-such-doc").
						Scopes(gormfilter.Select[*gorm.DB](f, opts, "d.id"), gormfilter.Where[*gorm.DB](f, opts)).
						Rows()
					if err != nil {
						t.Fatal(err)
					}
					admitted, flagged := outcome(t, rows, c.aliases())
					c.check(t, admitted, flagged)
					ran++
				})
			}
			t.Logf("%s: %d of %d cases", d.name, ran, len(cases))
		})
	}
}

// TestRefusedQueriesDoNotRun refuses a filter on a table that does not
// exist: the query's error is the refusal, so the query never ran.
func TestRefusedQueriesDoNotRun(t *testing.T) {
	f, err := resourcefilter.Parse([]byte(`{"kind":"conditional","conditions":{"subtrees":[{"type":"folder","external_id":"fin"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range databases(t) {
		var ids []string
		err := d.db.Table("no_such_table d").Select("d.id").
			Scopes(gormfilter.Where[*gorm.DB](f, gormfilter.Options{Columns: resourcefilter.Columns{ID: "d.id", Organization: "d.org_id"}})).
			Scan(&ids).Error
		var rfErr *resourcefilter.Error
		if !errors.As(err, &rfErr) || rfErr.Code != resourcefilter.CodeMissingColumn {
			t.Errorf("%s: got %v, want missing_column", d.name, err)
		}
		if err != nil && strings.Contains(strings.ToLower(err.Error()), "no_such_table") {
			t.Errorf("%s: the query ran: %v", d.name, err)
		}
	}
}

// renamed is SQLite's dialector under another database's name, so a scope
// renders for that database, and a query that ran would fail on SQLite.
type renamed struct {
	gorm.Dialector
	name string
}

func (r renamed) Name() string { return r.name }

// TestCorpusRefusalsThroughGORM gives both scopes every refusal of the
// corpus that concerns a render, with the refusal's database as the
// dialector's name: each is refused with its code, and its query never
// runs. A ParamStart is no option of the scopes, GORM numbering the
// placeholders, and an unknown column cannot be written in Columns.
func TestCorpusRefusalsThroughGORM(t *testing.T) {
	_, refusals := readAll(t)
	refused := 0
	for _, r := range refusals {
		if r.Options == nil {
			continue // the answer's, or Explain's: no query
		}
		t.Run(r.Name, func(t *testing.T) {
			opts, unknown := r.Options.gorm()
			switch {
			case unknown != "":
				t.Skipf("an unknown column, %s, cannot be written in Columns", unknown)
			case r.Options.ParamStart != 0:
				t.Skip("the scopes take no ParamStart: GORM numbers the placeholders")
			}
			f, err := resourcefilter.Parse(r.Answer)
			if err != nil {
				t.Fatal(err)
			}
			db, err := gorm.Open(renamed{sqlite.Open(":memory:"), r.Dialect}, quiet())
			if err != nil {
				t.Fatal(err)
			}
			for scope, apply := range map[string]func(*gorm.DB) *gorm.DB{
				"Where":  gormfilter.Where[*gorm.DB](f, opts),
				"Select": gormfilter.Select[*gorm.DB](f, opts, "d.id"),
			} {
				var ids []string
				err := db.Table("no_such_table d").Scopes(apply).Scan(&ids).Error
				var rfErr *resourcefilter.Error
				if !errors.As(err, &rfErr) || rfErr.Code != r.Error {
					t.Errorf("%s: got %v, want %s", scope, err, r.Error)
				}
				if err != nil && strings.Contains(err.Error(), "no_such_table") {
					t.Errorf("%s: the query ran: %v", scope, err)
				}
			}
			refused++
		})
	}
	t.Logf("%d refusals refused by both scopes", refused)
}
