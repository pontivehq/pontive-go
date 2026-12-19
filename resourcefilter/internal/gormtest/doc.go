// Package gormtest runs the resource filter corpus through the gormfilter
// scopes on GORM, on SQLite always and on Postgres and MySQL with
// RESOURCE_FILTERS=1 (POSTGRES_URL and MYSQL_URL name them), and the
// resourcefilter SQL helper's Postgres SQL through pgx and lib/pq. It is a
// module of its own, so the pontive-go module gains no GORM, driver or
// SQLite dependency; it is never imported, and only its tests run.
package gormtest
