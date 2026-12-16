package postgres

import (
	"fmt"

	"github.com/nooman57554/The_Orb/orb_libs/authorization"
)

// Runtime embeds the shared authorization Runtime, composed with a PostgreSQL SnapshotLoader.
// The PostgreSQL adapter does not implement its own engine, snapshot holder, synchronization loop,
// or middleware; it only provides composition and database loading.
type Runtime struct {
	*authorization.Runtime
}

// NewRuntime composes the PostgreSQL snapshot loader and the shared authorization runtime.
// Callers can provide optional authorization.RuntimeConfig to customize polling interval,
// retry backoff, or maximum policy age.
func NewRuntime(db DB, cfg ...authorization.RuntimeConfig) (*Runtime, error) {
	if db == nil {
		return nil, fmt.Errorf("database connection is required")
	}

	loader := NewSnapshotLoader(db)
	sharedRuntime, err := authorization.NewRuntime(loader, cfg...)
	if err != nil {
		return nil, fmt.Errorf("initialize shared runtime: %w", err)
	}

	return &Runtime{
		Runtime: sharedRuntime,
	}, nil
}
