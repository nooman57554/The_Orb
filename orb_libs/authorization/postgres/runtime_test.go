package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nooman57554/The_Orb/orb_libs/authorization"
)

func TestNewRuntime_ConvenienceConstructor(t *testing.T) {
	ctx := context.Background()

	// 1. Nil DB fails
	if _, err := NewRuntime(nil); err == nil {
		t.Fatal("expected error on nil DB")
	}

	// 2. Successful runtime composition
	db := &mockDB{
		queryRowFunc: func(ctx context.Context, sql string, args ...any) pgx.Row {
			return &mockRow{
				scanFunc: func(dest ...any) error {
					if len(dest) > 0 {
						if p, ok := dest[0].(*int64); ok {
							*p = 1
						}
					}
					return nil
				},
			}
		},
		beginTxFunc: func(ctx context.Context, txOptions pgx.TxOptions) (pgx.Tx, error) {
			return nil, pgx.ErrTxClosed
		},
	}

	rt, err := NewRuntime(db, authorization.DefaultRuntimeConfig())
	if err != nil {
		t.Fatalf("create postgres runtime: %v", err)
	}

	if rt.Authorizer() == nil {
		t.Fatal("expected non-nil authorizer")
	}
	if rt.Engine() == nil {
		t.Fatal("expected non-nil engine")
	}
	if rt.Holder() == nil {
		t.Fatal("expected non-nil holder")
	}

	// Start begins synchronization
	if err := rt.Start(ctx); err != nil {
		t.Fatalf("start runtime: %v", err)
	}
	defer rt.Stop()

	// Stopping twice is idempotent
	rt.Stop()
	rt.Stop()
}

func TestNewRuntime_CustomConfig(t *testing.T) {
	db := &mockDB{}
	cfg := authorization.RuntimeConfig{
		PollInterval: 100 * time.Millisecond,
		RetryBackoff: 20 * time.Millisecond,
		MaxPolicyAge: 5 * time.Minute,
	}

	rt, err := NewRuntime(db, cfg)
	if err != nil {
		t.Fatalf("create runtime with custom config: %v", err)
	}
	if rt == nil {
		t.Fatal("expected non-nil runtime")
	}
}
