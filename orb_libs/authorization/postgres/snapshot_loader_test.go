package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nooman57554/The_Orb/orb_libs/authorization"
)

// mockRow implements pgx.Row
type mockRow struct {
	scanFunc func(dest ...any) error
}

func (r *mockRow) Scan(dest ...any) error {
	if r.scanFunc != nil {
		return r.scanFunc(dest...)
	}
	return nil
}

// mockDB implements DB interface for testing error handling and transaction options.
type mockDB struct {
	queryRowFunc func(ctx context.Context, sql string, args ...any) pgx.Row
	beginTxFunc  func(ctx context.Context, txOptions pgx.TxOptions) (pgx.Tx, error)
}

func (m *mockDB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if m.queryRowFunc != nil {
		return m.queryRowFunc(ctx, sql, args...)
	}
	return &mockRow{}
}

func (m *mockDB) BeginTx(ctx context.Context, txOptions pgx.TxOptions) (pgx.Tx, error) {
	if m.beginTxFunc != nil {
		return m.beginTxFunc(ctx, txOptions)
	}
	return nil, errors.New("not implemented")
}

func TestSnapshotLoader_GetLatestVersion(t *testing.T) {
	ctx := context.Background()

	// 1. Successful version query
	dbSuccess := &mockDB{
		queryRowFunc: func(ctx context.Context, sql string, args ...any) pgx.Row {
			return &mockRow{
				scanFunc: func(dest ...any) error {
					if len(dest) > 0 {
						if p, ok := dest[0].(*int64); ok {
							*p = 42
						}
					}
					return nil
				},
			}
		},
	}
	loaderSuccess := NewSnapshotLoader(dbSuccess)
	v, err := loaderSuccess.GetLatestVersion(ctx)
	if err != nil {
		t.Fatalf("expected success, got error: %v", err)
	}
	if v != 42 {
		t.Fatalf("expected version 42, got %d", v)
	}

	// 2. Query error must be propagated, never silently substituted
	dbError := &mockDB{
		queryRowFunc: func(ctx context.Context, sql string, args ...any) pgx.Row {
			return &mockRow{
				scanFunc: func(dest ...any) error {
					return errors.New("connection reset by peer")
				},
			}
		},
	}
	loaderError := NewSnapshotLoader(dbError)
	_, err = loaderError.GetLatestVersion(ctx)
	if err == nil {
		t.Fatalf("expected error from GetLatestVersion when query fails, got nil")
	}
}

func TestSnapshotLoader_LoadSnapshot_BeginTxFailure(t *testing.T) {
	ctx := context.Background()

	expectedErr := errors.New("pool exhausted")
	db := &mockDB{
		beginTxFunc: func(ctx context.Context, txOptions pgx.TxOptions) (pgx.Tx, error) {
			if txOptions.IsoLevel != pgx.RepeatableRead {
				t.Errorf("expected RepeatableRead isolation, got %v", txOptions.IsoLevel)
			}
			if txOptions.AccessMode != pgx.ReadOnly {
				t.Errorf("expected ReadOnly access mode, got %v", txOptions.AccessMode)
			}
			return nil, expectedErr
		},
	}

	loader := NewSnapshotLoader(db)
	_, err := loader.LoadSnapshot(ctx)
	if !errors.Is(err, expectedErr) {
		t.Fatalf("expected %v, got %v", expectedErr, err)
	}
}

// mockTx implements pgx.Tx for transaction testing
type mockTx struct {
	queryRowFunc func(ctx context.Context, sql string, args ...any) pgx.Row
	queryFunc    func(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	rolledBack   bool
}

func (m *mockTx) Begin(ctx context.Context) (pgx.Tx, error) { return nil, nil }
func (m *mockTx) Commit(ctx context.Context) error          { return nil }
func (m *mockTx) Rollback(ctx context.Context) error {
	m.rolledBack = true
	return nil
}
func (m *mockTx) CopyFrom(ctx context.Context, tableName pgx.Identifier, columnNames []string, rowSrc pgx.CopyFromSource) (int64, error) {
	return 0, nil
}
func (m *mockTx) SendBatch(ctx context.Context, b *pgx.Batch) pgx.BatchResults { return nil }
func (m *mockTx) LargeObjects() pgx.LargeObjects                               { return pgx.LargeObjects{} }
func (m *mockTx) Prepare(ctx context.Context, name, sql string) (*pgconn.StatementDescription, error) {
	return nil, nil
}
func (m *mockTx) Exec(ctx context.Context, sql string, arguments ...any) (commandTag pgconn.CommandTag, err error) {
	return pgconn.CommandTag{}, nil
}
func (m *mockTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if m.queryFunc != nil {
		return m.queryFunc(ctx, sql, args...)
	}
	return nil, errors.New("unimplemented query")
}
func (m *mockTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if m.queryRowFunc != nil {
		return m.queryRowFunc(ctx, sql, args...)
	}
	return &mockRow{}
}
func (m *mockTx) Conn() *pgx.Conn { return nil }

func TestSnapshotLoader_LoadSnapshot_VersionQueryFailureRollback(t *testing.T) {
	ctx := context.Background()

	tx := &mockTx{
		queryRowFunc: func(ctx context.Context, sql string, args ...any) pgx.Row {
			return &mockRow{
				scanFunc: func(dest ...any) error {
					return errors.New("syntax error")
				},
			}
		},
	}

	db := &mockDB{
		beginTxFunc: func(ctx context.Context, txOptions pgx.TxOptions) (pgx.Tx, error) {
			return tx, nil
		},
	}

	loader := NewSnapshotLoader(db)
	_, err := loader.LoadSnapshot(ctx)
	if err == nil {
		t.Fatalf("expected error from LoadSnapshot when version query fails")
	}
	if !tx.rolledBack {
		t.Fatalf("expected transaction to be rolled back on error")
	}
}

type mockRows struct {
	data   [][]any
	idx    int
	closed bool
}

func (r *mockRows) Close()                                       { r.closed = true }
func (r *mockRows) Err() error                                   { return nil }
func (r *mockRows) CommandTag() pgconn.CommandTag                { return pgconn.CommandTag{} }
func (r *mockRows) FieldDescriptions() []pgconn.FieldDescription { return nil }
func (r *mockRows) Values() ([]any, error)                       { return nil, nil }
func (r *mockRows) RawValues() [][]byte                          { return nil }
func (r *mockRows) Conn() *pgx.Conn                              { return nil }
func (r *mockRows) Next() bool {
	if r.idx < len(r.data) {
		r.idx++
		return true
	}
	return false
}
func (r *mockRows) Scan(dest ...any) error {
	row := r.data[r.idx-1]
	for i := range dest {
		switch d := dest[i].(type) {
		case *string:
			*d = row[i].(string)
		case *uuid.UUID:
			*d = row[i].(uuid.UUID)
		case **uuid.UUID:
			*d = row[i].(*uuid.UUID)
		default:
			return errors.New("unsupported scan dest")
		}
	}
	return nil
}

func TestSnapshotLoader_LoadSnapshot_ConsistentViewAndCommit(t *testing.T) {
	ctx := context.Background()

	userID := uuid.New()
	tenantID := uuid.New()
	roleID := uuid.New()

	var committed bool
	var queryRows []*mockRows

	tx := &mockTx{
		queryRowFunc: func(ctx context.Context, sql string, args ...any) pgx.Row {
			if !strings.Contains(sql, "authz_policy_version") {
				t.Fatalf("expected query against authz_policy_version inside snapshot tx, got %q", sql)
			}
			return &mockRow{
				scanFunc: func(dest ...any) error {
					*(dest[0].(*int64)) = 7
					return nil
				},
			}
		},
		queryFunc: func(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
			var rows *mockRows
			switch {
			case strings.Contains(sql, "FROM permissions"):
				rows = &mockRows{data: [][]any{{authorization.PermTenantRead, "tenant"}}}
			case strings.Contains(sql, "FROM roles"):
				var nilTenant *uuid.UUID
				rows = &mockRows{data: [][]any{{roleID, "TENANT_USER", "system_tenant", nilTenant}}}
			case strings.Contains(sql, "FROM role_permissions"):
				rows = &mockRows{data: [][]any{{roleID, authorization.PermTenantRead}}}
			case strings.Contains(sql, "FROM users"):
				rows = &mockRows{data: [][]any{{userID, "active"}}}
			case strings.Contains(sql, "FROM tenants"):
				rows = &mockRows{data: [][]any{{tenantID, "active"}}}
			case strings.Contains(sql, "tenant_id IS NULL"):
				rows = &mockRows{}
			case strings.Contains(sql, "tenant_id IS NOT NULL"):
				rows = &mockRows{data: [][]any{{userID, tenantID, roleID}}}
			default:
				return nil, errors.New("unexpected query: " + sql)
			}
			queryRows = append(queryRows, rows)
			return rows, nil
		},
	}

	// Override Commit tracking via wrapper tx
	commitTx := &commitTrackingTx{mockTx: tx, onCommit: func() { committed = true }}

	db := &mockDB{
		beginTxFunc: func(ctx context.Context, txOptions pgx.TxOptions) (pgx.Tx, error) {
			if txOptions.IsoLevel != pgx.RepeatableRead || txOptions.AccessMode != pgx.ReadOnly {
				t.Fatalf("expected REPEATABLE READ READ ONLY tx, got %+v", txOptions)
			}
			return commitTx, nil
		},
	}

	loader := NewSnapshotLoader(db)
	snap, err := loader.LoadSnapshot(ctx)
	if err != nil {
		t.Fatalf("expected LoadSnapshot to succeed, got %v", err)
	}
	if !committed {
		t.Fatalf("expected read transaction to commit after validation")
	}
	if snap.Version() != 7 {
		t.Fatalf("expected snapshot version 7 from same tx, got %d", snap.Version())
	}
	for i, r := range queryRows {
		if !r.closed {
			t.Errorf("expected row set %d to be closed", i)
		}
	}
}

type commitTrackingTx struct {
	*mockTx
	onCommit func()
}

func (c *commitTrackingTx) Commit(ctx context.Context) error {
	if c.onCommit != nil {
		c.onCommit()
	}
	return nil
}

// Compile-time check that SnapshotLoader implements authorization.SnapshotSource
var _ authorization.SnapshotSource = (*SnapshotLoader)(nil)
