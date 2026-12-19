package gormfilter

import (
	"strings"

	"github.com/pontivehq/pontive-go/resourcefilter"
)

// DB is the part of *gorm.DB the scopes use, as a type constraint, so this
// package needs no GORM: Name, the dialector's name, which *gorm.DB has
// from its Config; Where and Select; and AddError, which fails the query.
// Write the scopes with *gorm.DB: Where[*gorm.DB](filter, opts).
type DB[T any] interface {
	Name() string
	Where(query any, args ...any) T
	Select(query any, args ...any) T
	AddError(err error) error
}

// Options say how the scopes render a filter, as [resourcefilter.SQLOptions]
// do but for the dialect, which they read from the query.
type Options struct {
	// Columns map what the filter matches to the query's columns, as SQL in
	// the terms of GORM's FROM: docs.org_id for db.Model(&Doc{}), d.org_id
	// for db.Table("docs d").
	Columns resourcefilter.Columns
	// Hierarchy is, with Columns.Parent, the table the recursive query
	// walks, for a copy that keeps only parents.
	Hierarchy *resourcefilter.Hierarchy
	// Actions are the more_actions wanted as boolean columns, which
	// [Select] adds in order. [Where] checks them too, so the two scopes
	// given the same Options refuse alike.
	Actions []resourcefilter.ActionColumn
}

// Where is a scope adding the filter's condition, the rows the asked action
// admits, to the query's WHERE, ANDed with the caller's own conditions:
//
//	db.Model(&Doc{}).Scopes(gormfilter.Where[*gorm.DB](filter, opts)).Find(&docs)
//
// A filter that cannot be applied fails the query (see the package doc).
func Where[T DB[T]](f *resourcefilter.ResourceFilter, opts Options) func(T) T {
	return func(tx T) T {
		q, err := render(f, opts, tx.Name())
		if err != nil {
			return refuse(tx, err)
		}
		return tx.Where(q.Where, q.WhereParams...)
	}
}

// Select is a scope selecting columns, the caller's own, such as "docs.*",
// then one boolean column per Options.Actions, true or false, never NULL:
//
//	db.Model(&Doc{}).Scopes(gormfilter.Select[*gorm.DB](filter, opts, "docs.*"), gormfilter.Where[*gorm.DB](filter, opts)).Find(&docs)
//
// GORM's Select replaces any earlier one, so columns are every column the
// query reads; with none, the action columns alone. It adds no condition:
// use it with [Where]. A filter that cannot be applied fails the query
// (see the package doc).
func Select[T DB[T]](f *resourcefilter.ResourceFilter, opts Options, columns ...string) func(T) T {
	return func(tx T) T {
		q, err := render(f, opts, tx.Name())
		if err != nil {
			return refuse(tx, err)
		}
		list := columns
		if q.Select != "" {
			list = append(list[:len(list):len(list)], q.Select)
		}
		if len(list) == 0 {
			return tx
		}
		return tx.Select(strings.Join(list, ", "), q.SelectParams...)
	}
}

// render is the filter for the query's database: ? placeholders, which
// GORM numbers with the caller's own, and each Postgres list one
// TextArray, which GORM binds as one parameter.
func render(f *resourcefilter.ResourceFilter, opts Options, name string) (resourcefilter.SQL, error) {
	if f == nil {
		return resourcefilter.SQL{}, &resourcefilter.Error{
			Code: resourcefilter.CodeInvalidOption, Field: "filter", Message: "no filter: the *ResourceFilter is nil",
		}
	}
	dialect := resourcefilter.Dialect(name)
	switch dialect {
	case resourcefilter.Postgres, resourcefilter.MySQL, resourcefilter.SQLite:
	default:
		return resourcefilter.SQL{}, &resourcefilter.Error{
			Code: resourcefilter.CodeInvalidOption, Field: "Dialect",
			Message: `GORM's dialector "` + name + `" is not postgres, mysql or sqlite`,
		}
	}
	return f.SQL(resourcefilter.SQLOptions{
		Dialect:      dialect,
		Placeholders: resourcefilter.Question,
		Columns:      opts.Columns,
		Hierarchy:    opts.Hierarchy,
		Actions:      opts.Actions,
	})
}

// refuse fails the query: the error, so GORM runs nothing, and 1=0, so the
// query could never run wide.
func refuse[T DB[T]](tx T, err error) T {
	_ = tx.AddError(err)
	return tx.Where("1=0")
}
