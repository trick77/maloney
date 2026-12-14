// Package store opens the SQLite database (pure-Go ncruces driver, so the
// binary stays CGO_ENABLED=0 and the image distroless) and applies the
// embedded migrations.
package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"

	// Registers the "sqlite3" database/sql driver. Since v0.34 it carries the
	// wasm build itself; importing its embed package as well only makes it
	// print a warning on every boot.
	_ "github.com/ncruces/go-sqlite3/driver"
	"github.com/trick77/ship/kit/migrate"
	"github.com/trick77/ship/kit/sqlitex"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Open opens (creating if needed) the SQLite database at path with kit's
// PRAGMAs: busy timeout, WAL, foreign keys. Callers run Migrate separately.
func Open(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite3", sqlitex.DSN(path))
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// Each pooled connection is its own wasm SQLite instance with its own
	// memory, and database/sql opens one per concurrent caller with no
	// ceiling. The service needs few: the scheduler, the webhook, the
	// readiness ping and a spare.
	db.SetMaxOpenConns(4)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}
	return db, nil
}

// Migrate applies every embedded migration not yet recorded, each in its own
// transaction, in version order (kit's migrate).
func Migrate(ctx context.Context, db *sql.DB) error {
	files, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		return err
	}
	if _, err := migrate.Up(ctx, db, files, migrate.Options{Dialect: migrate.SQLite}); err != nil {
		return err
	}
	return nil
}
