// Package sqlitetest runs the resource filter corpus's SQLite renders on
// SQLite, in memory, and checks the rows each admits. It is a module of its
// own, so the pontive-go module gains no SQLite dependency; it is never
// imported, and only its tests run.
package sqlitetest
