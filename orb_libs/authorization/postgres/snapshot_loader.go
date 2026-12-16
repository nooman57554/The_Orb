package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/nooman57554/The_Orb/orb_libs/authorization"
)

// DB defines the minimal PostgreSQL interface required to load authorization snapshots.
type DB interface {
	BeginTx(ctx context.Context, txOptions pgx.TxOptions) (pgx.Tx, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// SnapshotLoader loads consistent PolicySnapshots from a PostgreSQL database.
// It implements authorization.SnapshotSource.
type SnapshotLoader struct {
	db DB
}

var _ authorization.SnapshotSource = (*SnapshotLoader)(nil)

// NewSnapshotLoader creates a new PostgreSQL SnapshotLoader.
func NewSnapshotLoader(db DB) *SnapshotLoader {
	return &SnapshotLoader{db: db}
}

// GetLatestVersion queries the current authoritative policy version from the dedicated policy version table.
// If the query fails, it propagates the error and does not substitute a default version.
func (l *SnapshotLoader) GetLatestVersion(ctx context.Context) (int64, error) {
	var version int64
	err := l.db.QueryRow(ctx, "SELECT version FROM authz_policy_version WHERE id = 1").Scan(&version)
	if err != nil {
		return 0, fmt.Errorf("query latest policy version: %w", err)
	}
	return version, nil
}

// LoadSnapshot loads a complete, transactionally consistent snapshot using a REPEATABLE READ read-only transaction.
// All policy tables and the authoritative policy version are read from a single MVCC snapshot.
func (l *SnapshotLoader) LoadSnapshot(ctx context.Context) (*authorization.PolicySnapshot, error) {
	tx, err := l.db.BeginTx(ctx, pgx.TxOptions{
		IsoLevel:   pgx.RepeatableRead,
		AccessMode: pgx.ReadOnly,
	})
	if err != nil {
		return nil, fmt.Errorf("begin snapshot transaction: %w", err)
	}
	defer tx.Rollback(ctx)

	// 1. Determine authoritative version within the same consistent read transaction
	var version int64
	err = tx.QueryRow(ctx, "SELECT version FROM authz_policy_version WHERE id = 1").Scan(&version)
	if err != nil {
		return nil, fmt.Errorf("query policy version: %w", err)
	}

	data := authorization.SnapshotData{
		Version:             version,
		CreatedAt:           time.Now().UTC(),
		Users:               make(map[string]authorization.UserPolicy),
		Tenants:             make(map[string]authorization.TenantPolicy),
		PlatformAssignments: make(map[string]string),
		TenantAssignments:   make(map[string]map[string]string),
		Roles:               make(map[string]authorization.RolePolicy),
		Permissions:         make(map[string]authorization.PermissionDefinition),
	}

	// 2. Load Permissions Catalog
	permRows, err := tx.Query(ctx, "SELECT name, scope FROM permissions")
	if err != nil {
		return nil, fmt.Errorf("load permissions catalog: %w", err)
	}
	for permRows.Next() {
		var name, scope string
		if err := permRows.Scan(&name, &scope); err != nil {
			permRows.Close()
			return nil, fmt.Errorf("scan permission: %w", err)
		}
		data.Permissions[name] = authorization.PermissionDefinition{
			Name:  name,
			Scope: authorization.Scope(scope),
		}
	}
	permErr := permRows.Err()
	permRows.Close()
	if permErr != nil {
		return nil, fmt.Errorf("permissions rows error: %w", permErr)
	}

	// 3. Load Roles
	roleRows, err := tx.Query(ctx, "SELECT id, name, scope, tenant_id FROM roles")
	if err != nil {
		return nil, fmt.Errorf("load roles: %w", err)
	}
	for roleRows.Next() {
		var (
			roleID   uuid.UUID
			name     string
			scope    string
			tenantID *uuid.UUID
		)
		if err := roleRows.Scan(&roleID, &name, &scope, &tenantID); err != nil {
			roleRows.Close()
			return nil, fmt.Errorf("scan role: %w", err)
		}

		var tidStr *string
		if tenantID != nil && *tenantID != uuid.Nil {
			s := tenantID.String()
			tidStr = &s
		}

		data.Roles[roleID.String()] = authorization.RolePolicy{
			ID:          roleID.String(),
			Name:        name,
			Scope:       authorization.RoleScope(scope),
			TenantID:    tidStr,
			Permissions: make([]string, 0),
		}
	}
	roleErr := roleRows.Err()
	roleRows.Close()
	if roleErr != nil {
		return nil, fmt.Errorf("roles rows error: %w", roleErr)
	}

	// 4. Load Role Permissions
	rpRows, err := tx.Query(ctx, `
		SELECT rp.role_id, p.name
		FROM role_permissions rp
		JOIN permissions p ON p.id = rp.permission_id
	`)
	if err != nil {
		return nil, fmt.Errorf("load role permissions: %w", err)
	}
	for rpRows.Next() {
		var (
			roleID   uuid.UUID
			permName string
		)
		if err := rpRows.Scan(&roleID, &permName); err != nil {
			rpRows.Close()
			return nil, fmt.Errorf("scan role permission: %w", err)
		}
		roleKey := roleID.String()
		if role, exists := data.Roles[roleKey]; exists {
			role.Permissions = append(role.Permissions, permName)
			data.Roles[roleKey] = role
		}
	}
	rpErr := rpRows.Err()
	rpRows.Close()
	if rpErr != nil {
		return nil, fmt.Errorf("role permissions rows error: %w", rpErr)
	}

	// 5. Load Users
	userRows, err := tx.Query(ctx, "SELECT id, status FROM users")
	if err != nil {
		return nil, fmt.Errorf("load users: %w", err)
	}
	for userRows.Next() {
		var (
			userID uuid.UUID
			status string
		)
		if err := userRows.Scan(&userID, &status); err != nil {
			userRows.Close()
			return nil, fmt.Errorf("scan user: %w", err)
		}
		data.Users[userID.String()] = authorization.UserPolicy{
			Active: status == "active",
		}
	}
	userErr := userRows.Err()
	userRows.Close()
	if userErr != nil {
		return nil, fmt.Errorf("users rows error: %w", userErr)
	}

	// 6. Load Tenants
	tenantRows, err := tx.Query(ctx, "SELECT id, status FROM tenants")
	if err != nil {
		return nil, fmt.Errorf("load tenants: %w", err)
	}
	for tenantRows.Next() {
		var (
			tenantID uuid.UUID
			status   string
		)
		if err := tenantRows.Scan(&tenantID, &status); err != nil {
			tenantRows.Close()
			return nil, fmt.Errorf("scan tenant: %w", err)
		}
		data.Tenants[tenantID.String()] = authorization.TenantPolicy{
			Active: status == "active",
		}
	}
	tenantErr := tenantRows.Err()
	tenantRows.Close()
	if tenantErr != nil {
		return nil, fmt.Errorf("tenants rows error: %w", tenantErr)
	}

	// 7. Load Platform Role Assignments
	pRows, err := tx.Query(ctx, "SELECT user_id, role_id FROM role_assignments WHERE tenant_id IS NULL")
	if err != nil {
		return nil, fmt.Errorf("load platform role assignments: %w", err)
	}
	for pRows.Next() {
		var (
			userID uuid.UUID
			roleID uuid.UUID
		)
		if err := pRows.Scan(&userID, &roleID); err != nil {
			pRows.Close()
			return nil, fmt.Errorf("scan platform role assignment: %w", err)
		}
		data.PlatformAssignments[userID.String()] = roleID.String()
	}
	pErr := pRows.Err()
	pRows.Close()
	if pErr != nil {
		return nil, fmt.Errorf("platform assignments rows error: %w", pErr)
	}

	// 8. Load Tenant Role Assignments
	tRows, err := tx.Query(ctx, "SELECT user_id, tenant_id, role_id FROM role_assignments WHERE tenant_id IS NOT NULL")
	if err != nil {
		return nil, fmt.Errorf("load tenant role assignments: %w", err)
	}
	for tRows.Next() {
		var (
			userID   uuid.UUID
			tenantID uuid.UUID
			roleID   uuid.UUID
		)
		if err := tRows.Scan(&userID, &tenantID, &roleID); err != nil {
			tRows.Close()
			return nil, fmt.Errorf("scan tenant role assignment: %w", err)
		}
		uKey := userID.String()
		tKey := tenantID.String()
		if _, exists := data.TenantAssignments[uKey]; !exists {
			data.TenantAssignments[uKey] = make(map[string]string)
		}
		data.TenantAssignments[uKey][tKey] = roleID.String()
	}
	tErr := tRows.Err()
	tRows.Close()
	if tErr != nil {
		return nil, fmt.Errorf("tenant assignments rows error: %w", tErr)
	}

	// 9. Build and validate immutable snapshot
	snapshot, err := authorization.NewPolicySnapshot(data)
	if err != nil {
		return nil, fmt.Errorf("validate loaded snapshot: %w", err)
	}

	// Commit consistent read transaction only after all reads and validation succeed
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit snapshot read tx: %w", err)
	}

	return snapshot, nil
}
