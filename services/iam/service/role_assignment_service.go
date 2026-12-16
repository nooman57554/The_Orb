package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/nooman57554/The_Orb/services/iam/model"
	"github.com/nooman57554/The_Orb/services/iam/repository"
)

var (
	ErrCannotModifyOwnPlatformRole   = errors.New("cannot change or remove your own platform role")
	ErrCannotRemoveLastPlatformAdmin = errors.New("cannot remove or demote the last active platform administrator")
	ErrInvalidPlatformRole           = errors.New("role is not a valid platform role")
)

type AssignmentScope string

const (
	AssignmentScopePlatform AssignmentScope = "platform"
	AssignmentScopeTenant   AssignmentScope = "tenant"
)

type AssignRoleRequest struct {
	Scope    AssignmentScope `json:"scope"`
	UserID   uuid.UUID       `json:"user_id"`
	RoleID   uuid.UUID       `json:"role_id"`
	TenantID uuid.UUID       `json:"tenant_id,omitempty"`
}

type RemoveRoleRequest struct {
	Scope    AssignmentScope `json:"scope"`
	UserID   uuid.UUID       `json:"user_id"`
	TenantID uuid.UUID       `json:"tenant_id,omitempty"`
}

// RoleAssignmentService consolidates all platform and tenant role assignment operations.
type RoleAssignmentService struct {
	roleAssignRepo repository.RoleAssignmentRepository
	roleRepo       repository.RoleRepository
	userRepo       repository.UserRepository
	tenantRepo     repository.TenantRepository
}

func NewRoleAssignmentService(
	roleAssignRepo repository.RoleAssignmentRepository,
	roleRepo repository.RoleRepository,
	userRepo repository.UserRepository,
	tenantRepo repository.TenantRepository,
) (*RoleAssignmentService, error) {
	if roleAssignRepo == nil || roleRepo == nil || userRepo == nil || tenantRepo == nil {
		return nil, fmt.Errorf("role assignment service dependencies are required")
	}

	return &RoleAssignmentService{
		roleAssignRepo: roleAssignRepo,
		roleRepo:       roleRepo,
		userRepo:       userRepo,
		tenantRepo:     tenantRepo,
	}, nil
}

// AssignRole assigns or replaces a role assignment in either platform or tenant scope.
func (s *RoleAssignmentService) AssignRole(
	ctx context.Context,
	actorID uuid.UUID,
	req AssignRoleRequest,
) error {
	if req.UserID == uuid.Nil || req.RoleID == uuid.Nil {
		return fmt.Errorf("user ID and role ID are required")
	}

	switch req.Scope {
	case AssignmentScopePlatform:
		return s.AssignPlatformRole(ctx, actorID, req.UserID, req.RoleID)
	case AssignmentScopeTenant:
		return s.AssignTenantRole(ctx, req.TenantID, req.UserID, req.RoleID)
	default:
		return fmt.Errorf("invalid assignment scope: %q", req.Scope)
	}
}

// AssignPlatformRole assigns or replaces another user's platform role.
// Self-demotion is prevented: an actor cannot modify their own platform role.
func (s *RoleAssignmentService) AssignPlatformRole(
	ctx context.Context,
	actorID uuid.UUID,
	targetUserID, roleID uuid.UUID,
) error {
	if targetUserID == uuid.Nil || roleID == uuid.Nil {
		return fmt.Errorf("target user ID and role ID are required")
	}

	// Invariant: Platform admin cannot modify their own platform role
	if actorID != uuid.Nil && actorID == targetUserID {
		return ErrCannotModifyOwnPlatformRole
	}

	// Validate target role exists and has platform scope
	targetRole, err := s.roleRepo.GetByID(ctx, roleID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return ErrRoleNotFound
		}
		return fmt.Errorf("get target role: %w", err)
	}
	if targetRole.Scope != model.RoleScopePlatform {
		return ErrInvalidPlatformRole
	}

	// Validate target user exists and is active
	targetUser, err := s.userRepo.GetByID(ctx, targetUserID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return repository.ErrNotFound
		}
		return fmt.Errorf("get target user: %w", err)
	}
	if targetUser == nil {
		return repository.ErrNotFound
	}
	if targetUser.Status != "active" {
		return ErrInactiveUser
	}

	// Service-level check for last admin invariant (persistence layer also enforces transactionally)
	currentRole, err := s.roleAssignRepo.GetPlatformRole(ctx, targetUserID)
	if err == nil && currentRole != nil && currentRole.Name == "PLATFORM_ADMIN" && targetRole.Name != "PLATFORM_ADMIN" {
		count, err := s.roleAssignRepo.CountPlatformAdmins(ctx)
		if err != nil {
			return fmt.Errorf("count platform admins: %w", err)
		}
		if count <= 1 {
			return ErrCannotRemoveLastPlatformAdmin
		}
	}

	if err := s.roleAssignRepo.AssignPlatformRole(ctx, targetUserID, roleID); err != nil {
		if errors.Is(err, repository.ErrLastPlatformAdmin) {
			return ErrCannotRemoveLastPlatformAdmin
		}
		return err
	}

	return nil
}

// RemovePlatformRole removes another user's platform role.
// Self-demotion is prevented: an actor cannot remove their own platform role.
func (s *RoleAssignmentService) RemovePlatformRole(
	ctx context.Context,
	actorID uuid.UUID,
	targetUserID uuid.UUID,
) error {
	if targetUserID == uuid.Nil {
		return fmt.Errorf("target user ID is required")
	}

	// Invariant: Platform admin cannot remove their own platform role
	if actorID != uuid.Nil && actorID == targetUserID {
		return ErrCannotModifyOwnPlatformRole
	}

	currentRole, err := s.roleAssignRepo.GetPlatformRole(ctx, targetUserID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return repository.ErrNotFound
		}
		return fmt.Errorf("get platform role: %w", err)
	}

	if currentRole.Name == "PLATFORM_ADMIN" {
		count, err := s.roleAssignRepo.CountPlatformAdmins(ctx)
		if err != nil {
			return fmt.Errorf("count platform admins: %w", err)
		}
		if count <= 1 {
			return ErrCannotRemoveLastPlatformAdmin
		}
	}

	if err := s.roleAssignRepo.RemovePlatformRole(ctx, targetUserID); err != nil {
		if errors.Is(err, repository.ErrLastPlatformAdmin) {
			return ErrCannotRemoveLastPlatformAdmin
		}
		return err
	}

	return nil
}

// AssignTenantRole assigns or replaces a user's role in a tenant.
// Authoritative rules:
// - A platform administrator can assign eligible tenant roles in any tenant.
// - A tenant administrator can assign any eligible tenant role within their own tenant.
// - No permission-subset delegation restriction is imposed.
// - Genuine domain integrity invariants are enforced (tenant active, user active, role validity, last admin).
func (s *RoleAssignmentService) AssignTenantRole(
	ctx context.Context,
	tenantID, targetUserID, roleID uuid.UUID,
) error {
	if tenantID == uuid.Nil || targetUserID == uuid.Nil || roleID == uuid.Nil {
		return fmt.Errorf("tenant ID, target user ID, and role ID are required")
	}

	// 1. Verify tenant exists and is active
	tenant, err := s.tenantRepo.GetByID(ctx, tenantID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return ErrTenantNotFound
		}
		return fmt.Errorf("get tenant: %w", err)
	}
	if tenant.Status != "active" {
		return ErrInactiveTenant
	}

	// 2. Verify target user exists and is active
	targetUser, err := s.userRepo.GetByID(ctx, targetUserID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return repository.ErrNotFound
		}
		return fmt.Errorf("get target user: %w", err)
	}
	if targetUser == nil {
		return repository.ErrNotFound
	}
	if targetUser.Status != "active" {
		return ErrInactiveUser
	}

	// 3. Verify target role exists, is not platform-scoped, and custom role belongs to this tenant
	targetRole, err := s.roleRepo.GetByID(ctx, roleID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return ErrRoleNotFound
		}
		return fmt.Errorf("get role: %w", err)
	}
	if targetRole.Scope == model.RoleScopePlatform {
		return ErrPrivilegeEscalation
	}
	if targetRole.Scope == model.RoleScopeCustomTenant {
		if targetRole.TenantID == nil || *targetRole.TenantID != tenantID {
			return ErrInvalidRoleForTenant
		}
	}

	// 4. Check last active tenant admin protection (precheck, repository enforces transactionally)
	currentRole, err := s.roleAssignRepo.GetTenantRole(ctx, targetUserID, tenantID)
	if err == nil && currentRole != nil {
		if currentRole.Name == "TENANT_ADMIN_RW" && targetRole.Name != "TENANT_ADMIN_RW" {
			adminCount, cErr := s.roleAssignRepo.CountActiveTenantAdmins(ctx, tenantID)
			if cErr != nil {
				return fmt.Errorf("check admin count: %w", cErr)
			}
			if adminCount <= 1 {
				return ErrCannotRemoveLastAdmin
			}
		}
	}

	if err := s.roleAssignRepo.AssignTenantRole(ctx, targetUserID, tenantID, roleID); err != nil {
		if errors.Is(err, repository.ErrLastTenantAdmin) {
			return ErrCannotRemoveLastAdmin
		}
		return err
	}

	return nil
}

// RemoveTenantRole removes a user's membership from a tenant.
func (s *RoleAssignmentService) RemoveTenantRole(
	ctx context.Context,
	tenantID, targetUserID uuid.UUID,
) error {
	if tenantID == uuid.Nil || targetUserID == uuid.Nil {
		return fmt.Errorf("tenant ID and user ID are required")
	}

	currentRole, err := s.roleAssignRepo.GetTenantRole(ctx, targetUserID, tenantID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return ErrMemberNotFound
		}
		return fmt.Errorf("get current role: %w", err)
	}

	if currentRole.Name == "TENANT_ADMIN_RW" {
		adminCount, err := s.roleAssignRepo.CountActiveTenantAdmins(ctx, tenantID)
		if err != nil {
			return fmt.Errorf("check admin count: %w", err)
		}
		if adminCount <= 1 {
			return ErrCannotRemoveLastAdmin
		}
	}

	if err := s.roleAssignRepo.RemoveTenantRole(ctx, targetUserID, tenantID); err != nil {
		if errors.Is(err, repository.ErrLastTenantAdmin) {
			return ErrCannotRemoveLastAdmin
		}
		if errors.Is(err, repository.ErrNotFound) {
			return ErrMemberNotFound
		}
		return fmt.Errorf("remove member: %w", err)
	}

	return nil
}

// RemoveRole removes a role assignment in either platform or tenant scope.
func (s *RoleAssignmentService) RemoveRole(
	ctx context.Context,
	actorID uuid.UUID,
	req RemoveRoleRequest,
) error {
	if req.UserID == uuid.Nil {
		return fmt.Errorf("user ID is required")
	}

	switch req.Scope {
	case AssignmentScopePlatform:
		return s.RemovePlatformRole(ctx, actorID, req.UserID)
	case AssignmentScopeTenant:
		return s.RemoveTenantRole(ctx, req.TenantID, req.UserID)
	default:
		return fmt.Errorf("invalid assignment scope: %q", req.Scope)
	}
}

// GetPlatformRole returns a user's current platform role, if any.
func (s *RoleAssignmentService) GetPlatformRole(ctx context.Context, userID uuid.UUID) (*model.Role, error) {
	if userID == uuid.Nil {
		return nil, fmt.Errorf("user ID is required")
	}
	role, err := s.roleAssignRepo.GetPlatformRole(ctx, userID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, ErrRoleNotFound
		}
		return fmt.Errorf("get platform role: %w", err)
	}
	return role, nil
}

// GetTenantRole returns a user's current role in a tenant, if any.
func (s *RoleAssignmentService) GetTenantRole(ctx context.Context, userID, tenantID uuid.UUID) (*model.Role, error) {
	if userID == uuid.Nil || tenantID == uuid.Nil {
		return nil, fmt.Errorf("user ID and tenant ID are required")
	}
	role, err := s.roleAssignRepo.GetTenantRole(ctx, userID, tenantID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, ErrMemberNotFound
		}
		return fmt.Errorf("get tenant role: %w", err)
	}
	return role, nil
}

// ListUsersByRole lists members belonging to a role in a tenant.
func (s *RoleAssignmentService) ListUsersByRole(ctx context.Context, tenantID, roleID uuid.UUID) ([]model.TenantMemberRecord, error) {
	if tenantID == uuid.Nil || roleID == uuid.Nil {
		return nil, fmt.Errorf("tenant ID and role ID are required")
	}
	return s.roleAssignRepo.ListUsersByTenantRole(ctx, tenantID, roleID)
}
