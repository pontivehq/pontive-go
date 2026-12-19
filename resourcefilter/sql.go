package resourcefilter

import (
	"database/sql/driver"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Dialect is the database an [SQL] is rendered for.
type Dialect string

const (
	// Postgres numbers its placeholders ($1, $2), or writes ? with
	// [Question], and binds each list as one [TextArray] parameter.
	Postgres Dialect = "postgres"
	// MySQL uses ? placeholders, one per value, and JSON_OVERLAPS for
	// ancestors (MySQL 8.0.17 and later).
	MySQL Dialect = "mysql"
	// SQLite uses ? placeholders, one per value, and json_each for
	// ancestors.
	SQLite Dialect = "sqlite"
)

// Placeholders are how a Postgres [SQL] writes its placeholders. The zero
// value is the dialect's own: Dollar in Postgres, Question in MySQL and
// SQLite.
type Placeholders string

const (
	// Dollar numbers Postgres's placeholders, $1, $2, from
	// [SQLOptions].ParamStart: for a query the caller writes whole, with
	// pgx or lib/pq. It is Postgres's default, and Postgres's only.
	Dollar Placeholders = "dollar"
	// Question writes ? for each value, in every dialect: for a builder
	// that numbers the placeholders itself as it puts the query together,
	// as GORM, squirrel, Bun and goqu do on Postgres. MySQL and SQLite use
	// it anyway.
	Question Placeholders = "question"
)

// TextArray is a list bound as one Postgres text[] parameter: a
// driver.Valuer, whose value is Postgres's array literal with every element
// quoted, such as {"folder:fin","doc \"4\""}. pgx, lib/pq and GORM all
// bind it as one parameter, where GORM would expand a []string into
// ($1,$2) and lib/pq would refuse one. A nil or empty TextArray is {}, the
// empty array.
type TextArray []string

// Value is the array as Postgres's array literal: each element in double
// quotes, its " and \ escaped with a \, so a comma, a brace, a space, an
// empty string or the word NULL stays the string it is.
func (a TextArray) Value() (driver.Value, error) {
	var sb strings.Builder
	sb.WriteByte('{')
	for i, v := range a {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteByte('"')
		// Byte by byte: " and \ never occur inside a multi-byte UTF-8
		// character, and every other byte is kept as it is.
		for j := 0; j < len(v); j++ {
			if v[j] == '"' || v[j] == '\\' {
				sb.WriteByte('\\')
			}
			sb.WriteByte(v[j])
		}
		sb.WriteByte('"')
	}
	sb.WriteByte('}')
	return sb.String(), nil
}

// Columns are where the copy keeps what a filter matches, each a column
// expression such as d.org_id. "" is not given: a condition that needs a
// column not given is refused with missing_column, never dropped.
type Columns struct {
	// ID is the row's id: its Pontive id, or its external id where the copy
	// names resources by one.
	ID string
	// Organization is the row's organization: its Pontive id or its external
	// id; NULL for the instance's own rows.
	Organization string
	// Ancestors are the row's ancestors, root side first, as an array: text[]
	// in Postgres, a JSON array in MySQL and SQLite.
	Ancestors string
	// Parent is, instead of Ancestors, with a [Hierarchy]: the row's parent,
	// which the recursive query walks up from.
	Parent string
}

// Hierarchy is, for a copy that keeps only parents, the one table holding
// the resources rows sit below, all of one type.
type Hierarchy struct {
	// Table is the table, as folders.
	Table string
	// ID is its id column, as id.
	ID string
	// Parent is its parent column, as parent_id.
	Parent string
	// Type is the type of its rows, as folder: a subtree of another type
	// cannot be walked and is refused with unmapped_type.
	Type string
}

// ActionColumn is one of the answer's more_actions wanted as a boolean
// column of Select, under Alias.
type ActionColumn struct {
	// Action is the permission, a key of the answer's more_actions, as
	// doc:update.
	Action string
	// Alias is the column's name, as can_update.
	Alias string
}

// SQLOptions say how [ResourceFilter.SQL] renders a filter.
type SQLOptions struct {
	// Dialect is required: Postgres, MySQL or SQLite. The placeholders and
	// functions differ.
	Dialect Dialect
	// Columns map what the filter matches to the copy's columns.
	Columns Columns
	// Hierarchy is, with Columns.Parent, the table the recursive query
	// walks.
	Hierarchy *Hierarchy
	// Actions are the more_actions wanted as boolean columns of Select, in
	// order.
	Actions []ActionColumn
	// Placeholders are, in Postgres, Dollar ($1, $2; the default) or
	// Question (?), for a builder that numbers them itself. MySQL and SQLite
	// always write ?: Question is accepted there, Dollar refused.
	Placeholders Placeholders
	// ParamStart is, in Postgres with Dollar placeholders, the first
	// placeholder's number, after the caller's own; 0 is 1.
	ParamStart int
	// ExpandLists is, in Postgres, one placeholder per value instead of one
	// [TextArray] per list; its ancestors are ARRAY[…]::text[], so the
	// ancestors column must be text[] (the bound TextArray takes the
	// column's type, varchar[] too).
	ExpandLists bool
}

// SQL is a filter as SQL: Where, a boolean expression for the rows the
// asked action admits; Select, one boolean column per [SQLOptions].Actions,
// each true or false, never NULL, "" without; and their values.
type SQL struct {
	Select string
	Where  string
	// Params are SelectParams then WhereParams, in the order a
	// SELECT …, {Select} FROM … WHERE {Where} query uses them.
	Params []any
	// SelectParams are Select's values alone, and WhereParams Where's, for
	// a builder that adds the select and the where apart (GORM's Select and
	// Where, squirrel's Column and Where), each with its own values: with ?
	// placeholders, one list bound in the wrong place gives another query.
	SelectParams []any
	WhereParams  []any
}

// SQL renders the filter for Postgres, MySQL or SQLite. Every value from
// the answer is a parameter; column and table names come only from opts. A
// condition that needs a column opts does not give is refused with
// missing_column, a subtree of a type the Hierarchy does not hold with
// unmapped_type, an action not among more_actions with unknown_action, and
// a malformed option with invalid_option, before anything is rendered.
//
// In Postgres each list is one [TextArray] parameter, which pgx, lib/pq
// and GORM bind as one text[]. An action column is (…) IS TRUE, so a NULL
// organization or ancestors column makes it false, not NULL.
func (f *ResourceFilter) SQL(opts SQLOptions) (SQL, error) {
	if err := checkOptions(opts); err != nil {
		return SQL{}, err
	}
	actions := make([]*ActionFilter, len(opts.Actions))
	for i, a := range opts.Actions {
		if a.Alias == "" {
			return SQL{}, invalidOption(fmt.Sprintf("Actions[%d].Alias", i), "an action's column alias is required")
		}
		af, err := f.Action(a.Action)
		if err != nil {
			return SQL{}, err
		}
		actions[i] = af
	}

	// Every filter's columns are checked before any is rendered.
	for _, af := range actions {
		if err := checkColumns(af, opts); err != nil {
			return SQL{}, err
		}
	}
	if err := checkColumns(&f.ActionFilter, opts); err != nil {
		return SQL{}, err
	}

	b := &builder{
		o:        opts,
		next:     max(opts.ParamStart, 1),
		arrays:   opts.Dialect == Postgres && !opts.ExpandLists,
		question: opts.Dialect != Postgres || opts.Placeholders == Question,
		params:   []any{},
	}
	selects := make([]string, len(actions))
	for i, af := range actions {
		e := b.expression(af)
		// A flag is true or false, never NULL: a NULL organization or
		// ancestors column makes a condition NULL, which a WHERE reads as
		// false but a column would carry as NULL.
		if e != "(1=0)" && e != "(1=1)" {
			e += " IS TRUE"
		}
		selects[i] = e + " AS " + opts.Actions[i].Alias
	}
	n := len(b.params)
	where := b.expression(&f.ActionFilter)
	return SQL{
		Select:       strings.Join(selects, ", "),
		Where:        where,
		Params:       b.params,
		SelectParams: slices.Clone(b.params[:n]),
		WhereParams:  slices.Clone(b.params[n:]),
	}, nil
}

func checkOptions(o SQLOptions) error {
	switch o.Dialect {
	case Postgres, MySQL, SQLite:
	default:
		return invalidOption("Dialect", "Dialect is postgres, mysql or sqlite")
	}

	if h := o.Hierarchy; h != nil {
		for _, field := range []struct{ name, value string }{{"Table", h.Table}, {"ID", h.ID}, {"Parent", h.Parent}, {"Type", h.Type}} {
			if field.value == "" {
				return invalidOption("Hierarchy."+field.name, "Hierarchy."+field.name+" is required")
			}
		}
		if o.Columns.Ancestors != "" {
			return invalidOption("Hierarchy", "Columns.Ancestors and Hierarchy are two ways to match subtrees: give one")
		}
		if o.Columns.Parent == "" {
			return newError(CodeMissingColumn, "Columns.Parent", "Hierarchy walks up from Columns.Parent")
		}
	} else if o.Columns.Parent != "" {
		return invalidOption("Hierarchy", "Columns.Parent needs the Hierarchy table it walks")
	}

	switch o.Placeholders {
	case "", Question:
	case Dollar:
		if o.Dialect != Postgres {
			return invalidOption("Placeholders", "Dollar placeholders are Postgres's; MySQL and SQLite write ?")
		}
	default:
		return invalidOption("Placeholders", "Placeholders is Dollar or Question")
	}
	if o.ParamStart != 0 {
		if o.Dialect != Postgres {
			return invalidOption("ParamStart", "ParamStart numbers Postgres placeholders only")
		}
		if o.Placeholders == Question {
			return invalidOption("ParamStart", "ParamStart numbers Dollar placeholders; with Question the builder numbers them")
		}
		if o.ParamStart < 1 {
			return invalidOption("ParamStart", "ParamStart is a whole number from 1")
		}
	}
	if o.ExpandLists && o.Dialect != Postgres {
		return invalidOption("ExpandLists", "ExpandLists is for Postgres; MySQL and SQLite always expand")
	}
	return nil
}

// checkColumns refuses, before anything is rendered, a condition of f whose
// column o does not give: a condition is never dropped.
func checkColumns(f *ActionFilter, o SQLOptions) error {
	needs := func(name, value, why string) error {
		if value == "" {
			return newError(CodeMissingColumn, "Columns."+name, why+" needs Columns."+name)
		}
		return nil
	}
	c := f.conditions
	switch f.kind {
	case KindNone:
		return nil
	case KindAll:
		if len(f.suspended) > 0 {
			return needs("Organization", o.Columns.Organization, "excluding suspended organizations")
		}
		return nil
	}
	if c.AnyOrganization {
		if err := needs("Organization", o.Columns.Organization, "any_organization"); err != nil {
			return err
		}
	}
	if len(c.Organizations) > 0 {
		if err := needs("Organization", o.Columns.Organization, "organizations"); err != nil {
			return err
		}
	}
	if len(c.Subtrees) > 0 {
		if h := o.Hierarchy; h != nil {
			for i, e := range c.Subtrees {
				if e.Type != h.Type {
					return newError(CodeUnmappedType, fmt.Sprintf("conditions.subtrees[%d]", i),
						fmt.Sprintf("a %s subtree is not in the %s hierarchy", e.Type, h.Type))
				}
			}
		} else if err := needs("Ancestors", o.Columns.Ancestors, "subtrees"); err != nil {
			return err
		}
	}
	if len(c.Resources) > 0 || slices.ContainsFunc(c.Subtrees, func(e Entry) bool { return e.IncludeSelf }) {
		return needs("ID", o.Columns.ID, "resources")
	}
	return nil
}

// builder renders filters into one parameter list, so the action columns'
// and the WHERE's parameters are numbered and ordered as one query uses
// them.
type builder struct {
	o        SQLOptions
	next     int
	arrays   bool // Postgres, one TextArray per list
	question bool // ? placeholders
	params   []any
}

func (b *builder) expression(f *ActionFilter) string {
	cols := b.o.Columns
	org := cols.Organization
	suspended := plainValues(f.suspended)

	switch f.kind {
	case KindNone:
		return "(1=0)"
	case KindAll:
		if len(suspended) == 0 {
			return "(1=1)"
		}
		return "(" + org + " IS NULL OR " + b.notIn(org, suspended) + ")"
	}

	c := f.conditions
	var terms []string
	if c.AnyOrganization {
		if len(suspended) == 0 {
			terms = append(terms, org+" IS NOT NULL")
		} else {
			terms = append(terms, "("+org+" IS NOT NULL AND "+b.notIn(org, suspended)+")")
		}
	}
	if len(c.Organizations) > 0 {
		terms = append(terms, b.in(org, plainValues(c.Organizations)))
	}
	if len(c.Subtrees) > 0 {
		if b.o.Hierarchy != nil {
			terms = append(terms, b.tree(cols.Parent, b.o.Hierarchy, plainValues(c.Subtrees)))
		} else {
			values := make([]string, len(c.Subtrees))
			for i, e := range c.Subtrees {
				values[i] = subtreeValue(e)
			}
			terms = append(terms, b.overlap(cols.Ancestors, values))
		}
	}
	var ids []string
	for _, e := range c.Resources {
		ids = appendNew(ids, plainValue(e))
	}
	for _, e := range c.Subtrees {
		if e.IncludeSelf {
			ids = appendNew(ids, plainValue(e))
		}
	}
	if len(ids) > 0 {
		terms = append(terms, b.in(cols.ID, ids))
	}
	if len(terms) == 0 {
		return "(1=0)"
	}
	return "(" + strings.Join(terms, " OR ") + ")"
}

func (b *builder) placeholder(value any) string {
	b.params = append(b.params, value)
	if b.question {
		return "?"
	}
	p := "$" + strconv.Itoa(b.next)
	b.next++
	return p
}

func (b *builder) each(values []string) string {
	ps := make([]string, len(values))
	for i, v := range values {
		ps[i] = b.placeholder(v)
	}
	return strings.Join(ps, ", ")
}

func (b *builder) in(col string, values []string) string {
	if b.arrays {
		return col + " = ANY(" + b.placeholder(TextArray(slices.Clone(values))) + ")"
	}
	return col + " IN (" + b.each(values) + ")"
}

func (b *builder) notIn(col string, values []string) string {
	if b.arrays {
		return "NOT (" + col + " = ANY(" + b.placeholder(TextArray(slices.Clone(values))) + "))"
	}
	return col + " NOT IN (" + b.each(values) + ")"
}

func (b *builder) overlap(col string, values []string) string {
	switch b.o.Dialect {
	case Postgres:
		if b.arrays {
			// One array parameter, typed by the column, so a varchar[]
			// column works as a text[] one does.
			return col + " && " + b.placeholder(TextArray(slices.Clone(values)))
		}
		// Spelled out, the array is text[], so the column must be text[].
		return col + " && ARRAY[" + b.each(values) + "]::text[]"
	case MySQL:
		// A string argument is read as JSON; MariaDB refuses CAST(? AS JSON).
		return "JSON_OVERLAPS(" + col + ", " + b.placeholder(jsonArray(values)) + ")"
	default: // SQLite
		return "EXISTS (SELECT 1 FROM json_each(" + col + ") WHERE value IN (" + b.each(values) + "))"
	}
}

func (b *builder) tree(parent string, h *Hierarchy, values []string) string {
	anchors := b.in("t."+h.ID, values)
	return parent + " IN (WITH RECURSIVE pontive_tree(id) AS (" +
		"SELECT t." + h.ID + " FROM " + h.Table + " t WHERE " + anchors + " " +
		"UNION SELECT t." + h.ID + " FROM " + h.Table + " t JOIN pontive_tree p ON t." + h.Parent + " = p.id" +
		") SELECT id FROM pontive_tree)"
}

func plainValues(es []Entry) []string {
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = plainValue(e)
	}
	return out
}

// appendNew appends v unless list holds it already.
func appendNew(list []string, v string) []string {
	if slices.Contains(list, v) {
		return list
	}
	return append(list, v)
}

// jsonArray is values as JavaScript's JSON.stringify writes them, byte for
// byte, as every Pontive SDK sends MySQL's JSON parameter: " and \ escaped,
// \b \f \n \r \t, any other control character as \u00xx, and everything
// else as it is. encoding/json differs: it escapes <, > and &, and U+2028
// and U+2029 even with SetEscapeHTML(false).
func jsonArray(values []string) string {
	var sb strings.Builder
	sb.WriteByte('[')
	for i, v := range values {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteByte('"')
		for _, r := range v {
			switch r {
			case '"':
				sb.WriteString(`\"`)
			case '\\':
				sb.WriteString(`\\`)
			case '\b':
				sb.WriteString(`\b`)
			case '\f':
				sb.WriteString(`\f`)
			case '\n':
				sb.WriteString(`\n`)
			case '\r':
				sb.WriteString(`\r`)
			case '\t':
				sb.WriteString(`\t`)
			default:
				if r < 0x20 {
					fmt.Fprintf(&sb, `\u%04x`, r)
				} else {
					sb.WriteRune(r)
				}
			}
		}
		sb.WriteByte('"')
	}
	sb.WriteByte(']')
	return sb.String()
}
