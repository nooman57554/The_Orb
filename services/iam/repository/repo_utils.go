package repository

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nooman57554/The_Orb/orb_libs/dbconnector"
)

// dbPool abstracts the pgxpool.Pool methods used by PostgreSQL repositories so transactional
// write paths can be unit-tested cleanly without altering public repository constructors.
type dbPool interface {
	Begin(ctx context.Context) (pgx.Tx, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
}

func resolvePool(db *dbconnector.DBConnector) dbPool {
	if db == nil {
		return nil
	}
	pool := db.Pool()
	if pool == nil {
		return nil
	}
	return pool
}
