package repository

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nooman57554/The_Orb/services/iam/model"
)

// simulatedVersionDB simulates transactional state for authz_policy_version and authz_outbox,
// verifying commit vs rollback isolation and atomic version allocation within a single pgx.Tx.
type simulatedVersionDB struct {
	committedVersion int64
	committedOutbox  []OutboxRecord
	failOutboxInsert bool
	failCommit       bool
}

func newSimulatedVersionDB(initialVersion int64) *simulatedVersionDB {
	return &simulatedVersionDB{
		committedVersion: initialVersion,
		committedOutbox:  make([]OutboxRecord, 0),
	}
}

func (db *simulatedVersionDB) Begin(ctx context.Context) (pgx.Tx, error) {
	return &simulatedTx{
		db:             db,
		pendingVersion: db.committedVersion,
		pendingOutbox:  make([]OutboxRecord, 0),
	}, nil
}

func (db *simulatedVersionDB) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return nil, errors.New("unexpected non-tx Query in write test")
}

func (db *simulatedVersionDB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if strings.Contains(sql, "UPDATE tenants") && strings.Contains(sql, "SET name = $1") {
		return &simRow{
			scanFn: func(dest ...any) error {
				if p, ok := dest[0].(*time.Time); ok {
					*p = time.Now().UTC()
				}
				return nil
			},
		}
	}
	if strings.Contains(sql, "FROM authz_policy_version") {
		return &simRow{
			scanFn: func(dest ...any) error {
				*(dest[0].(*int64)) = db.committedVersion
				return nil
			},
		}
	}
	return &simRow{scanFn: func(dest ...any) error { return errors.New("unexpected QueryRow: " + sql) }}
}

func (db *simulatedVersionDB) Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, errors.New("unexpected non-tx Exec")
}

type simRow struct {
	scanFn func(dest ...any) error
}

func (r *simRow) Scan(dest ...any) error {
	if r.scanFn != nil {
		return r.scanFn(dest...)
	}
	return nil
}

type simulatedTx struct {
	db             *simulatedVersionDB
	pendingVersion int64
	pendingOutbox  []OutboxRecord
	committed      bool
	rolledBack     bool
	customTenantID *uuid.UUID
}

func (tx *simulatedTx) Begin(ctx context.Context) (pgx.Tx, error) { return nil, nil }
func (tx *simulatedTx) CopyFrom(ctx context.Context, tableName pgx.Identifier, columnNames []string, rowSrc pgx.CopyFromSource) (int64, error) {
	return 0, nil
}
func (tx *simulatedTx) SendBatch(ctx context.Context, b *pgx.Batch) pgx.BatchResults { return nil }
func (tx *simulatedTx) LargeObjects() pgx.LargeObjects                               { return pgx.LargeObjects{} }
func (tx *simulatedTx) Prepare(ctx context.Context, name, sql string) (*pgconn.StatementDescription, error) {
	return nil, nil
}
func (tx *simulatedTx) Conn() *pgx.Conn { return nil }
func (tx *simulatedTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return nil, errors.New("unexpected tx Query")
}

func (tx *simulatedTx) Commit(ctx context.Context) error {
	if tx.db.failCommit {
		return errors.New("commit failed")
	}
	tx.db.committedVersion = tx.pendingVersion
	tx.db.committedOutbox = append(tx.db.committedOutbox, tx.pendingOutbox...)
	tx.committed = true
	return nil
}

func (tx *simulatedTx) Rollback(ctx context.Context) error {
	if !tx.committed {
		tx.pendingVersion = tx.db.committedVersion
		tx.pendingOutbox = nil
		tx.rolledBack = true
	}
	return nil
}

func (tx *simulatedTx) Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
	switch {
	case strings.Contains(sql, "INSERT INTO authz_outbox"):
		if tx.db.failOutboxInsert {
			return pgconn.CommandTag{}, errors.New("insert authz_outbox failed")
		}
		tx.pendingOutbox = append(tx.pendingOutbox, OutboxRecord{
			ID:            arguments[0].(uuid.UUID),
			EventType:     arguments[1].(string),
			AggregateType: arguments[2].(string),
			AggregateID:   arguments[3].(string),
			Version:       arguments[4].(int64),
			Payload:       arguments[5].([]byte),
		})
		return pgconn.NewCommandTag("INSERT 0 1"), nil
	case strings.Contains(sql, "UPDATE users") || strings.Contains(sql, "UPDATE tenants"):
		return pgconn.NewCommandTag("UPDATE 1"), nil
	case strings.Contains(sql, "DELETE FROM"):
		return pgconn.NewCommandTag("DELETE 1"), nil
	default:
		return pgconn.NewCommandTag("INSERT 0 1"), nil
	}
}

func (tx *simulatedTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	switch {
	case strings.Contains(sql, "UPDATE authz_policy_version"):
		return &simRow{
			scanFn: func(dest ...any) error {
				tx.pendingVersion++
				*(dest[0].(*int64)) = tx.pendingVersion
				return nil
			},
		}
	case strings.Contains(sql, "RETURNING created_at, updated_at"):
		now := time.Now().UTC()
		return &simRow{
			scanFn: func(dest ...any) error {
				*(dest[0].(*time.Time)) = now
				*(dest[1].(*time.Time)) = now
				return nil
			},
		}
	case strings.Contains(sql, "RETURNING updated_at"):
		now := time.Now().UTC()
		return &simRow{
			scanFn: func(dest ...any) error {
				*(dest[0].(*time.Time)) = now
				return nil
			},
		}
	case strings.Contains(sql, "SELECT scope, tenant_id"):
		return &simRow{
			scanFn: func(dest ...any) error {
				*(dest[0].(*string)) = model.RoleScopeCustomTenant
				*(dest[1].(**uuid.UUID)) = tx.customTenantID
				return nil
			},
		}
	case strings.Contains(sql, "SELECT EXISTS") && strings.Contains(sql, "WHERE role_id"):
		return &simRow{
			scanFn: func(dest ...any) error {
				*(dest[0].(*bool)) = false
				return nil
			},
		}
	case strings.Contains(sql, "SELECT id FROM tenants"):
		return &simRow{
			scanFn: func(dest ...any) error {
				*(dest[0].(*uuid.UUID)) = args[0].(uuid.UUID)
				return nil
			},
		}
	case strings.Contains(sql, "SELECT (name ="):
		return &simRow{
			scanFn: func(dest ...any) error {
				*(dest[0].(*bool)) = false
				return nil
			},
		}
	case strings.Contains(sql, "SELECT EXISTS"):
		return &simRow{
			scanFn: func(dest ...any) error {
				*(dest[0].(*bool)) = false
				return nil
			},
		}
	default:
		return &simRow{scanFn: func(dest ...any) error { return errors.New("unexpected tx QueryRow: " + sql) }}
	}
}

func TestOutboxRepository_WriteEvent_SameTxAndRollback(t *testing.T) {
	ctx := context.Background()

	t.Run("increments policy version and inserts outbox record in same tx", func(t *testing.T) {
		db := newSimulatedVersionDB(1)
		outboxRepo := &PostgresOutboxRepository{pool: db}

		tx, err := db.Begin(ctx)
		if err != nil {
			t.Fatalf("begin tx: %v", err)
		}

		ver, err := outboxRepo.WriteEvent(ctx, tx, EventTenantRoleAssigned, "tenant", "t1", map[string]string{"k": "v"})
		if err != nil {
			t.Fatalf("WriteEvent failed: %v", err)
		}
		if ver != 2 {
			t.Fatalf("expected allocated version 2, got %d", ver)
		}
		// Before commit, committed state must still be untouched (version 1, 0 events)
		if db.committedVersion != 1 || len(db.committedOutbox) != 0 {
			t.Fatalf("committed state mutated before Commit()")
		}

		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("commit failed: %v", err)
		}
		if db.committedVersion != 2 || len(db.committedOutbox) != 1 || db.committedOutbox[0].Version != 2 {
			t.Fatalf("expected committed version 2 and 1 matching outbox event, got ver=%d events=%+v", db.committedVersion, db.committedOutbox)
		}
	})

	t.Run("rollback reverts policy version increment and outbox record", func(t *testing.T) {
		db := newSimulatedVersionDB(5)
		outboxRepo := &PostgresOutboxRepository{pool: db}
		roleAssignRepo := &PostgresRoleAssignmentRepository{pool: db, outboxRepo: outboxRepo}

		// Force failure inside outbox insert after policy version row update
		db.failOutboxInsert = true

		err := roleAssignRepo.AssignTenantRole(ctx, uuid.New(), uuid.New(), uuid.New())
		if err == nil {
			t.Fatalf("expected error when outbox insert fails")
		}
		if db.committedVersion != 5 || len(db.committedOutbox) != 0 {
			t.Fatalf("expected rollback to keep version at 5 with 0 outbox events, got ver=%d events=%d",
				db.committedVersion, len(db.committedOutbox))
		}
	})
}

func TestRetainedWritePaths_TransactionalVersioning(t *testing.T) {
	ctx := context.Background()
	db := newSimulatedVersionDB(1)
	outboxRepo := &PostgresOutboxRepository{pool: db}

	userRepo := &PostgresUserRepository{pool: db, outboxRepo: outboxRepo}
	tenantRepo := &PostgresTenantRepository{pool: db, outboxRepo: outboxRepo}
	roleAssignRepo := &PostgresRoleAssignmentRepository{pool: db, outboxRepo: outboxRepo}

	tenantID := uuid.New()
	roleRepo := &PostgresRoleRepository{pool: roleCustomTxPool{simulatedVersionDB: db, customTenantID: &tenantID}, outboxRepo: outboxRepo}

	expectedEvents := []string{
		EventUserCreated,
		EventTenantRoleAssigned, // CreateWithTenantRole
		EventUserStatusChanged,
		EventTenantCreated,
		EventTenantStatusChanged,
		EventRoleCreated,
		EventRoleUpdated,
		EventRoleDeleted,
		EventTenantRoleAssigned,
		EventTenantRoleRemoved,
		EventPlatformRoleAssigned,
		EventPlatformRoleRemoved,
	}

	// 1. User.Create
	if err := userRepo.Create(ctx, &model.User{Email: "a@example.com", PasswordHash: "h", Status: "active"}); err != nil {
		t.Fatalf("User.Create: %v", err)
	}
	// 2. User.CreateWithTenantRole
	if err := userRepo.CreateWithTenantRole(ctx, &model.User{Email: "b@example.com", PasswordHash: "h", Status: "active"}, tenantID, uuid.New()); err != nil {
		t.Fatalf("User.CreateWithTenantRole: %v", err)
	}
	// 3. User.SetStatus
	if err := userRepo.SetStatus(ctx, uuid.New(), "suspended"); err != nil {
		t.Fatalf("User.SetStatus: %v", err)
	}
	// 4. Tenant.Create
	if err := tenantRepo.Create(ctx, &model.Tenant{Name: "Acme", Slug: "acme", Status: "active"}); err != nil {
		t.Fatalf("Tenant.Create: %v", err)
	}
	// 5. Tenant.SetStatus
	if err := tenantRepo.SetStatus(ctx, tenantID, "deactivated"); err != nil {
		t.Fatalf("Tenant.SetStatus: %v", err)
	}
	// 6. Role.CreateCustom
	customRoleID := uuid.New()
	if err := roleRepo.CreateCustom(ctx, &model.Role{ID: customRoleID, Name: "Auditor", Scope: model.RoleScopeCustomTenant, TenantID: &tenantID}, []uuid.UUID{uuid.New()}); err != nil {
		t.Fatalf("Role.CreateCustom: %v", err)
	}
	// 7. Role.UpdateCustom
	if err := roleRepo.UpdateCustom(ctx, &model.Role{ID: customRoleID, Name: "Auditor2", TenantID: &tenantID}, []uuid.UUID{uuid.New()}); err != nil {
		t.Fatalf("Role.UpdateCustom: %v", err)
	}
	// 8. Role.DeleteCustom
	if err := roleRepo.DeleteCustom(ctx, customRoleID, tenantID); err != nil {
		t.Fatalf("Role.DeleteCustom: %v", err)
	}
	// 9. RoleAssignment.AssignTenantRole
	if err := roleAssignRepo.AssignTenantRole(ctx, uuid.New(), tenantID, uuid.New()); err != nil {
		t.Fatalf("AssignTenantRole: %v", err)
	}
	// 10. RoleAssignment.RemoveTenantRole
	if err := roleAssignRepo.RemoveTenantRole(ctx, uuid.New(), tenantID); err != nil {
		t.Fatalf("RemoveTenantRole: %v", err)
	}
	// 11. RoleAssignment.AssignPlatformRole
	if err := roleAssignRepo.AssignPlatformRole(ctx, uuid.New(), uuid.New()); err != nil {
		t.Fatalf("AssignPlatformRole: %v", err)
	}
	// 12. RoleAssignment.RemovePlatformRole
	if err := roleAssignRepo.RemovePlatformRole(ctx, uuid.New()); err != nil {
		t.Fatalf("RemovePlatformRole: %v", err)
	}

	wantVer := int64(1 + len(expectedEvents))
	if db.committedVersion != wantVer {
		t.Fatalf("expected version %d after %d mutations, got %d", wantVer, len(expectedEvents), db.committedVersion)
	}
	if len(db.committedOutbox) != len(expectedEvents) {
		t.Fatalf("expected %d outbox events, got %d", len(expectedEvents), len(db.committedOutbox))
	}
	for i, wantType := range expectedEvents {
		got := db.committedOutbox[i]
		if got.EventType != wantType {
			t.Errorf("event[%d]: expected type %q, got %q", i, wantType, got.EventType)
		}
		if got.Version != int64(2+i) {
			t.Errorf("event[%d]: expected version %d, got %d", i, 2+i, got.Version)
		}
	}

	// Verify non-authorization-relevant write: Tenant.Update (name change only)
	// must NOT increment policy version or emit an outbox event.
	if err := tenantRepo.Update(ctx, &model.Tenant{ID: tenantID, Name: "Renamed Acme"}); err != nil {
		t.Fatalf("Tenant.Update: %v", err)
	}
	if db.committedVersion != wantVer {
		t.Fatalf("Tenant.Update must not increment policy version: got %d, want %d", db.committedVersion, wantVer)
	}
	if len(db.committedOutbox) != len(expectedEvents) {
		t.Fatalf("Tenant.Update must not emit outbox events: got %d, want %d", len(db.committedOutbox), len(expectedEvents))
	}
}

type roleCustomTxPool struct {
	*simulatedVersionDB
	customTenantID *uuid.UUID
}

func (p roleCustomTxPool) Begin(ctx context.Context) (pgx.Tx, error) {
	return &simulatedTx{
		db:             p.simulatedVersionDB,
		pendingVersion: p.committedVersion,
		pendingOutbox:  make([]OutboxRecord, 0),
		customTenantID: p.customTenantID,
	}, nil
}

// Compile-time checks verifying repositories satisfy trimmed interfaces.
var (
	_ UserRepository           = (*PostgresUserRepository)(nil)
	_ TenantRepository         = (*PostgresTenantRepository)(nil)
	_ RoleRepository           = (*PostgresRoleRepository)(nil)
	_ RoleAssignmentRepository = (*PostgresRoleAssignmentRepository)(nil)
	_ OutboxRepository         = (*PostgresOutboxRepository)(nil)
)
