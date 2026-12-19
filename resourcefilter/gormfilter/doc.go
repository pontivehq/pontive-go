// Package gormfilter applies a resource filter (pontive-spec 60) to a GORM
// query, as two scopes: [Where], the rows the asked action admits, and
// [Select], the caller's columns and one boolean column per more_actions
// action.
//
//	opts := gormfilter.Options{
//		Columns: resourcefilter.Columns{ID: "docs.id", Organization: "docs.org_id", Ancestors: "docs.ancestor_ids"},
//		Actions: []resourcefilter.ActionColumn{{Action: "doc:update", Alias: "can_update"}},
//	}
//	var total int64
//	err := db.Model(&Doc{}).Where("title LIKE ?", q).
//		Scopes(gormfilter.Where[*gorm.DB](filter, opts)).
//		Count(&total).Error
//	var docs []Doc // CanUpdate bool `gorm:"->;-:migration"`
//	err = db.Model(&Doc{}).Where("title LIKE ?", q).
//		Scopes(gormfilter.Select[*gorm.DB](filter, opts, "docs.*"), gormfilter.Where[*gorm.DB](filter, opts)).
//		Order("docs.id").Limit(20).Find(&docs).Error
//
// The package imports no GORM, so pontive-go never sets your GORM's
// version: the scopes are generic over [DB], the part of *gorm.DB they use,
// and are written with it, Where[*gorm.DB], as Go cannot infer it. The
// database is read from the query's dialector, its Name(): postgres, mysql
// or sqlite (gorm.io/driver/postgres, mysql and sqlite, or
// github.com/glebarez/sqlite); any other is refused.
//
//   - Columns are SQL, as GORM writes the query's FROM: docs.org_id for
//     db.Model(&Doc{}) on the docs table, d.org_id for db.Table("docs d").
//   - Every value is a bound parameter: placeholders are ?, which GORM
//     numbers with the caller's own, and each Postgres list is one
//     [resourcefilter.TextArray], which GORM binds as one text[].
//   - GORM's Select replaces any earlier one: give Select every column the
//     query reads, such as "docs.*". Count with Where alone: a Select's
//     action columns have no place in a count.
//   - Each action column is true or false, never NULL; scan it into a bool.
//   - In MySQL, ids are compared as stored only under a binary collation:
//     give the id, organization and parent columns utf8mb4_bin or
//     utf8mb4_0900_bin.
//
// A filter that cannot be applied (a column the answer needs and Options
// do not give, an action not among more_actions, a database other than
// Postgres, MySQL and SQLite) is refused: the scope adds the
// [*resourcefilter.Error] to the query with AddError, so GORM runs nothing
// and the query's Error is it, and adds 1=0 to its WHERE, so it could never
// run wide.
package gormfilter
