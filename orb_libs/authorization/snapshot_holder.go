package authorization

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"
)

var (
	ErrOlderSnapshotVersion = errors.New("cannot apply older or equal snapshot version")
	ErrInvalidSnapshot      = errors.New("invalid authorization snapshot")
)

// RoleScope defines the scope category of a role in the IAM model.
type RoleScope string

const (
	RoleScopePlatform     RoleScope = "platform"
	RoleScopeSystemTenant RoleScope = "system_tenant"
	RoleScopeCustomTenant RoleScope = "custom_tenant"
)

// TenantPolicy contains authorization-relevant state for a tenant.
type TenantPolicy struct {
	Active bool `json:"active"`
}

// UserPolicy contains authorization-relevant state for a user.
type UserPolicy struct {
	Active bool `json:"active"`
}

// RolePolicy contains the normalized representation of a role.
type RolePolicy struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Scope       RoleScope `json:"scope"`
	TenantID    *string   `json:"tenant_id,omitempty"`
	Permissions []string  `json:"permissions"`
}

// PermissionDefinition defines the normalized catalog definition of a permission.
type PermissionDefinition struct {
	Name  string `json:"name"`
	Scope Scope  `json:"scope"`
}

// SnapshotData encapsulates the input raw data used to construct an immutable PolicySnapshot.
type SnapshotData struct {
	Version             int64
	CreatedAt           time.Time
	Users               map[string]UserPolicy
	Tenants             map[string]TenantPolicy
	PlatformAssignments map[string]string            // UserID -> RoleID
	TenantAssignments   map[string]map[string]string // UserID -> TenantID -> RoleID
	Roles               map[string]RolePolicy        // RoleID -> RolePolicy
	Permissions         map[string]PermissionDefinition
}

// PolicySnapshot represents a consistent, immutable point-in-time snapshot of the entire authorization policy.
// Internal map and slice structures are private to guarantee immutability after creation.
type PolicySnapshot struct {
	version             int64
	createdAt           time.Time
	users               map[string]UserPolicy
	tenants             map[string]TenantPolicy
	platformAssignments map[string]string            // UserID -> RoleID
	tenantAssignments   map[string]map[string]string // UserID -> TenantID -> RoleID
	roles               map[string]RolePolicy        // RoleID -> RolePolicy
	permissions         map[string]PermissionDefinition
}

// NewPolicySnapshot validates the provided data and creates a deep-copied, immutable PolicySnapshot.
func NewPolicySnapshot(data SnapshotData) (*PolicySnapshot, error) {
	if err := validateSnapshotData(&data); err != nil {
		return nil, err
	}

	snap := &PolicySnapshot{
		version:             data.Version,
		createdAt:           data.CreatedAt,
		users:               make(map[string]UserPolicy, len(data.Users)),
		tenants:             make(map[string]TenantPolicy, len(data.Tenants)),
		platformAssignments: make(map[string]string, len(data.PlatformAssignments)),
		tenantAssignments:   make(map[string]map[string]string, len(data.TenantAssignments)),
		roles:               make(map[string]RolePolicy, len(data.Roles)),
		permissions:         make(map[string]PermissionDefinition, len(data.Permissions)),
	}

	for k, v := range data.Users {
		snap.users[k] = v
	}
	for k, v := range data.Tenants {
		snap.tenants[k] = v
	}
	for k, v := range data.PlatformAssignments {
		snap.platformAssignments[k] = v
	}
	for uID, tMap := range data.TenantAssignments {
		clonedTMap := make(map[string]string, len(tMap))
		for tID, rID := range tMap {
			clonedTMap[tID] = rID
		}
		snap.tenantAssignments[uID] = clonedTMap
	}
	for k, r := range data.Roles {
		permsCopy := make([]string, len(r.Permissions))
		copy(permsCopy, r.Permissions)
		var tidCopy *string
		if r.TenantID != nil {
			s := *r.TenantID
			tidCopy = &s
		}
		snap.roles[k] = RolePolicy{
			ID:          r.ID,
			Name:        r.Name,
			Scope:       r.Scope,
			TenantID:    tidCopy,
			Permissions: permsCopy,
		}
	}
	for k, p := range data.Permissions {
		snap.permissions[k] = p
	}

	return snap, nil
}

func validateSnapshotData(d *SnapshotData) error {
	if d == nil {
		return fmt.Errorf("%w: snapshot data is nil", ErrInvalidSnapshot)
	}
	if d.Version <= 0 {
		return fmt.Errorf("%w: version must be greater than 0, got %d", ErrInvalidSnapshot, d.Version)
	}
	if d.CreatedAt.IsZero() {
		return fmt.Errorf("%w: creation timestamp cannot be zero", ErrInvalidSnapshot)
	}
	if d.Users == nil || d.Tenants == nil || d.PlatformAssignments == nil ||
		d.TenantAssignments == nil || d.Roles == nil || d.Permissions == nil {
		return fmt.Errorf("%w: all catalog maps must be initialized", ErrInvalidSnapshot)
	}

	// Validate permissions catalog
	for name, perm := range d.Permissions {
		if name != perm.Name {
			return fmt.Errorf("%w: permission key %q does not match name %q", ErrInvalidSnapshot, name, perm.Name)
		}
		if perm.Scope != ScopePlatform && perm.Scope != ScopeTenant {
			return fmt.Errorf("%w: permission %q has invalid scope %q", ErrInvalidSnapshot, name, perm.Scope)
		}
	}

	// Validate users catalog
	for uidStr := range d.Users {
		if _, err := uuid.Parse(uidStr); err != nil {
			return fmt.Errorf("%w: user ID %q is not a valid UUID", ErrInvalidSnapshot, uidStr)
		}
	}

	// Validate tenants catalog
	for tidStr := range d.Tenants {
		if _, err := uuid.Parse(tidStr); err != nil {
			return fmt.Errorf("%w: tenant ID %q is not a valid UUID", ErrInvalidSnapshot, tidStr)
		}
	}

	// Validate roles catalog & role-permission integrity
	for roleID, role := range d.Roles {
		if roleID != role.ID {
			return fmt.Errorf("%w: role key %q does not match ID %q", ErrInvalidSnapshot, roleID, role.ID)
		}

		for _, permName := range role.Permissions {
			permDef, exists := d.Permissions[permName]
			if !exists {
				return fmt.Errorf("%w: role %q references missing permission %q", ErrInvalidSnapshot, roleID, permName)
			}
			switch role.Scope {
			case RoleScopePlatform:
				if permDef.Scope != ScopePlatform {
					return fmt.Errorf("%w: platform role %q assigned non-platform permission %q", ErrInvalidSnapshot, roleID, permName)
				}
			case RoleScopeSystemTenant, RoleScopeCustomTenant:
				if permDef.Scope != ScopeTenant {
					return fmt.Errorf("%w: tenant role %q assigned non-tenant permission %q", ErrInvalidSnapshot, roleID, permName)
				}
			}
		}

		switch role.Scope {
		case RoleScopePlatform:
			if role.TenantID != nil && *role.TenantID != "" {
				return fmt.Errorf("%w: platform role %q cannot have tenant ID", ErrInvalidSnapshot, roleID)
			}
		case RoleScopeSystemTenant:
			if role.TenantID != nil && *role.TenantID != "" {
				return fmt.Errorf("%w: system tenant role %q cannot have specific tenant ID", ErrInvalidSnapshot, roleID)
			}
		case RoleScopeCustomTenant:
			if role.TenantID == nil || *role.TenantID == "" {
				return fmt.Errorf("%w: custom tenant role %q must have owning tenant ID", ErrInvalidSnapshot, roleID)
			}
			if _, exists := d.Tenants[*role.TenantID]; !exists {
				return fmt.Errorf("%w: custom tenant role %q belongs to non-existent tenant %q", ErrInvalidSnapshot, roleID, *role.TenantID)
			}
		default:
			return fmt.Errorf("%w: role %q has unknown scope %q", ErrInvalidSnapshot, roleID, role.Scope)
		}
	}

	// Validate Platform Role Assignments
	for userID, roleID := range d.PlatformAssignments {
		if _, exists := d.Users[userID]; !exists {
			return fmt.Errorf("%w: platform assignment references non-existent user %q", ErrInvalidSnapshot, userID)
		}
		role, exists := d.Roles[roleID]
		if !exists {
			return fmt.Errorf("%w: platform assignment references non-existent role %q", ErrInvalidSnapshot, roleID)
		}
		if role.Scope != RoleScopePlatform {
			return fmt.Errorf("%w: platform assignment for user %q references non-platform role %q", ErrInvalidSnapshot, userID, roleID)
		}
	}

	// Validate Tenant Role Assignments
	for userID, tenantMap := range d.TenantAssignments {
		if _, exists := d.Users[userID]; !exists {
			return fmt.Errorf("%w: tenant assignment references non-existent user %q", ErrInvalidSnapshot, userID)
		}
		for tenantID, roleID := range tenantMap {
			if _, exists := d.Tenants[tenantID]; !exists {
				return fmt.Errorf("%w: tenant assignment references non-existent tenant %q", ErrInvalidSnapshot, tenantID)
			}
			role, exists := d.Roles[roleID]
			if !exists {
				return fmt.Errorf("%w: tenant assignment references non-existent role %q", ErrInvalidSnapshot, roleID)
			}
			if role.Scope == RoleScopePlatform {
				return fmt.Errorf("%w: tenant assignment in tenant %q references platform role %q", ErrInvalidSnapshot, tenantID, roleID)
			}
			if role.Scope == RoleScopeCustomTenant {
				if role.TenantID == nil || *role.TenantID != tenantID {
					return fmt.Errorf("%w: custom role %q (owned by %v) assigned in tenant %q",
						ErrInvalidSnapshot, roleID, role.TenantID, tenantID)
				}
			}
		}
	}

	return nil
}

// Validate checks the structural and invariant integrity of a snapshot.
func (s *PolicySnapshot) Validate() error {
	if s == nil {
		return fmt.Errorf("%w: snapshot is nil", ErrInvalidSnapshot)
	}
	if s.version <= 0 {
		return fmt.Errorf("%w: version must be greater than 0, got %d", ErrInvalidSnapshot, s.version)
	}
	if s.createdAt.IsZero() {
		return fmt.Errorf("%w: creation timestamp cannot be zero", ErrInvalidSnapshot)
	}
	return nil
}

// Version returns the snapshot version.
func (s *PolicySnapshot) Version() int64 {
	if s == nil {
		return 0
	}
	return s.version
}

// CreatedAt returns when the snapshot was generated.
func (s *PolicySnapshot) CreatedAt() time.Time {
	if s == nil {
		return time.Time{}
	}
	return s.createdAt
}

// GetUser returns the user policy if present in snapshot.
func (s *PolicySnapshot) GetUser(userID string) (UserPolicy, bool) {
	if s == nil || s.users == nil {
		return UserPolicy{}, false
	}
	u, ok := s.users[userID]
	return u, ok
}

// GetTenant returns the tenant policy if present in snapshot.
func (s *PolicySnapshot) GetTenant(tenantID string) (TenantPolicy, bool) {
	if s == nil || s.tenants == nil {
		return TenantPolicy{}, false
	}
	t, ok := s.tenants[tenantID]
	return t, ok
}

// GetPlatformAssignment returns the platform role ID assigned to a user, if any.
func (s *PolicySnapshot) GetPlatformAssignment(userID string) (string, bool) {
	if s == nil || s.platformAssignments == nil {
		return "", false
	}
	r, ok := s.platformAssignments[userID]
	return r, ok
}

// GetTenantAssignment returns the role ID assigned to a user in a tenant, if any.
func (s *PolicySnapshot) GetTenantAssignment(userID, tenantID string) (string, bool) {
	if s == nil || s.tenantAssignments == nil {
		return "", false
	}
	userTenants, exists := s.tenantAssignments[userID]
	if !exists || userTenants == nil {
		return "", false
	}
	r, ok := userTenants[tenantID]
	return r, ok
}

// GetRole returns a copy of the role policy with safe permissions slice.
func (s *PolicySnapshot) GetRole(roleID string) (RolePolicy, bool) {
	if s == nil || s.roles == nil {
		return RolePolicy{}, false
	}
	r, ok := s.roles[roleID]
	if !ok {
		return RolePolicy{}, false
	}
	permsCopy := make([]string, len(r.Permissions))
	copy(permsCopy, r.Permissions)
	var tidCopy *string
	if r.TenantID != nil {
		s := *r.TenantID
		tidCopy = &s
	}
	return RolePolicy{
		ID:          r.ID,
		Name:        r.Name,
		Scope:       r.Scope,
		TenantID:    tidCopy,
		Permissions: permsCopy,
	}, true
}

// GetPermission returns the permission definition.
func (s *PolicySnapshot) GetPermission(name string) (PermissionDefinition, bool) {
	if s == nil || s.permissions == nil {
		return PermissionDefinition{}, false
	}
	p, ok := s.permissions[name]
	return p, ok
}

// UsersCount returns the number of users tracked in the snapshot.
func (s *PolicySnapshot) UsersCount() int {
	if s == nil {
		return 0
	}
	return len(s.users)
}

// TenantsCount returns the number of tenants tracked in the snapshot.
func (s *PolicySnapshot) TenantsCount() int {
	if s == nil {
		return 0
	}
	return len(s.tenants)
}

// SnapshotStatus provides diagnostic and health observability for the authorization snapshot.
type SnapshotStatus struct {
	Version               int64         `json:"version"`
	CreatedAt             time.Time     `json:"created_at"`
	Age                   time.Duration `json:"age"`
	LastSuccessfulRefresh time.Time     `json:"last_successful_refresh"`
	LastRefreshError      string        `json:"last_refresh_error,omitempty"`
	IsReady               bool          `json:"is_ready"`
	IsStale               bool          `json:"is_stale"`
}

// SnapshotHolder provides thread-safe access and atomic monotonic updates for a PolicySnapshot.
type SnapshotHolder struct {
	mu                    sync.RWMutex
	snapshot              *PolicySnapshot
	lastSuccessfulRefresh time.Time
	lastRefreshError      error
	lastRefreshAttempt    time.Time
}

// NewSnapshotHolder creates an empty SnapshotHolder.
func NewSnapshotHolder() *SnapshotHolder {
	return &SnapshotHolder{}
}

// Get returns the current snapshot or ErrPolicyUnavailable if none is loaded.
func (h *SnapshotHolder) Get() (*PolicySnapshot, error) {
	h.mu.RLock()
	defer h.mu.RUnlock()

	if h.snapshot == nil {
		return nil, ErrPolicyUnavailable
	}
	return h.snapshot, nil
}

// Set atomically replaces the snapshot, ensuring version monotonicity and invariant validation.
func (h *SnapshotHolder) Set(newSnapshot *PolicySnapshot) error {
	if newSnapshot == nil {
		return fmt.Errorf("%w: snapshot is nil", ErrInvalidSnapshot)
	}
	if err := newSnapshot.Validate(); err != nil {
		return err
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	if h.snapshot != nil && newSnapshot.Version() <= h.snapshot.Version() {
		return fmt.Errorf("%w: current version %d >= incoming version %d",
			ErrOlderSnapshotVersion, h.snapshot.Version(), newSnapshot.Version())
	}

	h.snapshot = newSnapshot
	// Initialize confirmation timestamp with snapshot creation time if newer, or current time
	if newSnapshot.CreatedAt().After(h.lastSuccessfulRefresh) {
		h.lastSuccessfulRefresh = newSnapshot.CreatedAt()
	} else if h.lastSuccessfulRefresh.IsZero() {
		h.lastSuccessfulRefresh = time.Now().UTC()
	}
	h.lastRefreshError = nil
	return nil
}

// Version returns the current snapshot version, or 0 if uninitialized.
func (h *SnapshotHolder) Version() int64 {
	h.mu.RLock()
	defer h.mu.RUnlock()

	if h.snapshot == nil {
		return 0
	}
	return h.snapshot.Version()
}

// Age returns the time elapsed since the current snapshot was generated.
func (h *SnapshotHolder) Age() time.Duration {
	h.mu.RLock()
	defer h.mu.RUnlock()

	if h.snapshot == nil {
		return 0
	}
	return time.Since(h.snapshot.CreatedAt())
}

// IsReady returns true if a valid snapshot is currently installed.
func (h *SnapshotHolder) IsReady() bool {
	h.mu.RLock()
	defer h.mu.RUnlock()

	return h.snapshot != nil
}

// RecordRefreshSuccess records that a refresh or version confirmation succeeded.
func (h *SnapshotHolder) RecordRefreshSuccess(t time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.lastSuccessfulRefresh = t
	h.lastRefreshAttempt = t
	h.lastRefreshError = nil
}

// RecordRefreshFailure records that a refresh or version check failed.
func (h *SnapshotHolder) RecordRefreshFailure(err error, t time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.lastRefreshError = err
	h.lastRefreshAttempt = t
}

// LastSuccessfulRefresh returns the timestamp of the last successful policy refresh or version confirmation.
func (h *SnapshotHolder) LastSuccessfulRefresh() time.Time {
	h.mu.RLock()
	defer h.mu.RUnlock()

	return h.lastSuccessfulRefresh
}

// LastRefreshError returns the last recorded policy refresh error, or nil if healthy.
func (h *SnapshotHolder) LastRefreshError() error {
	h.mu.RLock()
	defer h.mu.RUnlock()

	return h.lastRefreshError
}

// Status returns a health and freshness summary of the SnapshotHolder.
func (h *SnapshotHolder) Status(maxPolicyAge ...time.Duration) SnapshotStatus {
	h.mu.RLock()
	defer h.mu.RUnlock()

	status := SnapshotStatus{
		LastSuccessfulRefresh: h.lastSuccessfulRefresh,
		IsReady:               h.snapshot != nil,
	}

	if h.lastRefreshError != nil {
		status.LastRefreshError = h.lastRefreshError.Error()
	}

	if h.snapshot != nil {
		status.Version = h.snapshot.Version()
		status.CreatedAt = h.snapshot.CreatedAt()
		status.Age = time.Since(h.snapshot.CreatedAt())
		if len(maxPolicyAge) > 0 && maxPolicyAge[0] > 0 {
			lastConfirmed := h.lastSuccessfulRefresh
			if lastConfirmed.IsZero() {
				lastConfirmed = h.snapshot.CreatedAt()
			}
			status.IsStale = time.Since(lastConfirmed) > maxPolicyAge[0]
		}
	}

	return status
}
