package gormtest

import (
	"context"
	"database/sql"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	_ "github.com/jackc/pgx/v5/stdlib" // database/sql's "pgx"
	_ "github.com/lib/pq"              // database/sql's "postgres"
	"gorm.io/driver/postgres"

	"github.com/pontivehq/pontive-go/resourcefilter"
)

// querier is a Postgres connection the SQL helper's output runs on.
type querier struct {
	name  string
	query func(ctx context.Context, t *testing.T, query string, args ...any) *sql.Rows
	rows  func(ctx context.Context, t *testing.T, query string, args ...any) [][]any
}

// postgresDrivers are pgx's own connection in each of its query modes,
// pgx's database/sql driver, and lib/pq.
func postgresDrivers(t *testing.T) []querier {
	t.Helper()
	ctx := context.Background()
	url := os.Getenv("POSTGRES_URL")
	var out []querier

	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(ctx) })
	for _, mode := range []pgx.QueryExecMode{
		pgx.QueryExecModeCacheStatement,
		pgx.QueryExecModeCacheDescribe,
		pgx.QueryExecModeDescribeExec,
		pgx.QueryExecModeExec,
		pgx.QueryExecModeSimpleProtocol,
	} {
		out = append(out, querier{
			name: "pgx " + mode.String(),
			rows: func(ctx context.Context, t *testing.T, query string, args ...any) [][]any {
				t.Helper()
				rows, err := conn.Query(ctx, query, append([]any{mode}, args...)...)
				if err != nil {
					t.Fatalf("%s: %v", query, err)
				}
				defer rows.Close()
				var all [][]any
				for rows.Next() {
					values, err := rows.Values()
					if err != nil {
						t.Fatal(err)
					}
					all = append(all, values)
				}
				if err := rows.Err(); err != nil {
					t.Fatalf("%s: %v", query, err)
				}
				return all
			},
		})
	}

	for _, driver := range []struct{ name, driver string }{{"pgx stdlib", "pgx"}, {"pq", "postgres"}} {
		db, err := sql.Open(driver.driver, url)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		out = append(out, querier{
			name: driver.name,
			query: func(ctx context.Context, t *testing.T, query string, args ...any) *sql.Rows {
				t.Helper()
				rows, err := db.QueryContext(ctx, query, args...)
				if err != nil {
					t.Fatalf("%s: %v", query, err)
				}
				return rows
			},
		})
	}
	return out
}

// result is what q gives for query: the admitted ids and, per alias, the
// admitted ids whose flag is true, each flag true or false, never NULL.
func (q querier) result(t *testing.T, aliases []string, query string, args ...any) ([]string, map[string][]string) {
	t.Helper()
	ctx := context.Background()
	if q.query != nil {
		return outcome(t, q.query(ctx, t, query, args...), aliases)
	}
	admitted, flagged := []string{}, map[string][]string{}
	for _, row := range q.rows(ctx, t, query, args...) {
		id, _ := row[0].(string)
		admitted = append(admitted, id)
		for i, alias := range aliases {
			flag, ok := row[i+1].(bool)
			if !ok {
				t.Errorf("%s's %s is %#v, not true or false", id, alias, row[i+1])
			}
			if flag {
				flagged[alias] = append(flagged[alias], id)
			}
		}
	}
	return admitted, flagged
}

// dollars numbers ? placeholders $1, $2, as a builder's Postgres format
// does (squirrel's Dollar). The rendered SQL has no other ?.
func dollars(query string) string {
	var sb strings.Builder
	n := 0
	for _, r := range query {
		if r == '?' {
			n++
			sb.WriteString("$" + strconv.Itoa(n))
			continue
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

// TestSQLHelperThroughPostgresDrivers runs every case's Postgres SQL, each
// list one TextArray, on each driver: with Dollar placeholders after the
// caller's own value ($1, so ours from $2), and with Question placeholders
// put together as a builder does, the select's values, the caller's, then
// the where's, numbered after.
func TestSQLHelperThroughPostgresDrivers(t *testing.T) {
	if !enabled(t) {
		t.Skip("RESOURCE_FILTERS=1 runs it, with POSTGRES_URL and MYSQL_URL")
	}
	cases := readCorpus(t)
	pg := postgresDB(t, "postgres", postgres.Config{})
	drivers := postgresDrivers(t)
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			load(t, pg.db, resourcefilter.Postgres, &c)
			f := c.filter(t)

			opts := c.sqlOptions(t, resourcefilter.Postgres)
			opts.ParamStart = 2
			dollar, err := f.SQL(opts)
			if err != nil {
				t.Fatal(err)
			}
			opts.ParamStart = 0
			opts.Placeholders = resourcefilter.Question
			question, err := f.SQL(opts)
			if err != nil {
				t.Fatal(err)
			}

			selectList := func(s string) string {
				if s == "" {
					return "d.id"
				}
				return "d.id, " + s
			}
			for _, d := range drivers {
				t.Run(d.name, func(t *testing.T) {
					query := "SELECT " + selectList(dollar.Select) + " FROM docs d WHERE d.id <> $1 AND " + dollar.Where
					admitted, flagged := d.result(t, c.aliases(), query, append([]any{"pontive-no-such-doc"}, dollar.Params...)...)
					c.check(t, admitted, flagged)

					query = dollars("SELECT " + selectList(question.Select) + " FROM docs d WHERE d.id <> ? AND " + question.Where)
					args := slices.Concat(question.SelectParams, []any{"pontive-no-such-doc"}, question.WhereParams)
					admitted, flagged = d.result(t, c.aliases(), query, args...)
					c.check(t, admitted, flagged)
				})
			}
		})
	}
}

// TestTextArrayRoundTrips binds odd strings as one TextArray on each driver
// and reads each element back as it was sent.
func TestTextArrayRoundTrips(t *testing.T) {
	if !enabled(t) {
		t.Skip("RESOURCE_FILTERS=1 runs it, with POSTGRES_URL and MYSQL_URL")
	}
	values := resourcefilter.TextArray{
		"", "NULL", "null", "a,b", "{c}", "}", `x"y`, `back\slash`, `\"`, `\`, " lead", "trail ", "two  spaces",
		"tab\ttab", "new\nline", "été", "😀", "'quote'", "line\u2028sep", "<&>", "doc-é<&>", "folder:line sep\ttab\\",
	}
	for _, d := range postgresDrivers(t) {
		t.Run(d.name, func(t *testing.T) {
			// One row per element, in order: the array is one parameter.
			query := "SELECT x, true FROM unnest($1::text[]) WITH ORDINALITY AS u(x, n) ORDER BY n"
			got, _ := d.result(t, []string{"bound"}, query, values)
			if !slices.Equal(got, []string(values)) {
				t.Errorf("got %q, want %q", got, []string(values))
			}
			// ANY matches each element exactly, and only them.
			query = "SELECT x, true FROM unnest(ARRAY['NULL', 'nul', 'a', 'b', 'a,b', 'X\"Y', 'x\"y']) AS u(x) WHERE x = ANY($1)"
			got, _ = d.result(t, []string{"matched"}, query, values)
			if want := []string{"NULL", "a,b", `x"y`}; !sameIDs(got, want) {
				t.Errorf("ANY matched %q, want %q", got, want)
			}
		})
	}
}
