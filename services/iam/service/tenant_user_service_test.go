package service_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/nooman57554/The_Orb/orb_libs/authorization"
	"github.com/nooman57554/The_Orb/services/iam/model"
	"github.com/nooman57554/The_Orb/services/iam/repository"
	"github.com/nooman57554/The_Orb/services/iam/service"
)

func TestTenantUserService_LastAdminProtection(t *testing.T) {
	userRepo := newMockUserRepository()
	tenantRepo := newMockTenantRepository()
	roleRepo := newMockRoleRepository()
	roleAssignRepo := newMockRoleAssignmentRepo()

	roleAssignSvc, err := service.NewRoleAssignmentService(roleAssignRepo, roleRepo, userRepo, tenantRepo)
	if err != nil {
		t.Fatalf("failed to create role assignment service: %v", err)
	}

	tenantID := uuid.New()
	tenantRepo.tenants[tenantID] = &model.Tenant{ID: tenantID, Status: "active"}

	adminRoleID := uuid.New()
	adminRole := &model.Role{
		ID:    adminRoleID,
		Name:  "TENANT_ADMIN_RW",
		Scope: model.RoleScopeSystemTenant,
		Permissions: []model.Permission{
			{Name: authorization.PermTenantUserAssignRole},
			{Name: authorization.PermTenantUserRemove},
		},
	}
	roleRepo.roles[adminRoleID] = adminRole

	memberRoleID := uuid.New()
	memberRole := &model.Role{
		ID:    memberRoleID,
		Name:  "TENANT_USER",
		Scope: model.RoleScopeSystemTenant,
	}
	roleRepo.roles[memberRoleID] = memberRole

	adminUserID := uuid.New()
	userRepo.users[adminUserID] = &model.User{ID: adminUserID, Status: "active"}
	_ = userRepo.CreateWithTenantRole(context.Background(), userRepo.users[adminUserID], tenantID, adminRoleID)
	_ = roleAssignRepo.AssignTenantRole(context.Background(), adminUserID, tenantID, adminRoleID)

	roleAssignRepo.activeTenantAdmins[tenantID] = 1
	roleAssignRepo.roles[adminRoleID] = adminRole

	svc, err := service.NewTenantUserService(userRepo, tenantRepo, roleRepo, roleAssignSvc)
	if err != nil {
		t.Fatalf("failed to create tenant user service: %v", err)
	}

	// Attempting to demote the single admin to member role should fail with ErrCannotRemoveLastAdmin
	_, err = svc.ChangeTenantUserRole(context.Background(), tenantID, adminUserID, memberRoleID)
	if !errors.Is(err, service.ErrCannotRemoveLastAdmin) {
		t.Fatalf("expected ErrCannotRemoveLastAdmin on demote, got %v", err)
	}

	// Attempting to remove the single admin should fail with ErrCannotRemoveLastAdmin
	err = svc.RemoveTenantMember(context.Background(), tenantID, adminUserID)
	if !errors.Is(err, service.ErrCannotRemoveLastAdmin) {
		t.Fatalf("expected ErrCannotRemoveLastAdmin on remove, got %v", err)
	}
}

func TestTenantUserService_TenantAdminCanAssignRoleWithPermissionsTheyLack(t *testing.T) {
	// Verifies that role-delegation restriction is removed:
	// A tenant admin can assign any valid tenant role (system or custom owned by tenant)
	// even if the role contains permissions the tenant admin does not personally have.
	userRepo := newMockUserRepository()
	tenantRepo := newMockTenantRepository()
	roleRepo := newMockRoleRepository()
	roleAssignRepo := newMockRoleAssignmentRepo()

	roleAssignSvc, err := service.NewRoleAssignmentService(roleAssignRepo, roleRepo, userRepo, tenantRepo)
	if err != nil {
		t.Fatalf("failed to create role assignment service: %v", err)
	}

	tenantID := uuid.New()
	tenantRepo.tenants[tenantID] = &model.Tenant{ID: tenantID, Status: "active"}

	// Target role has permissions like workflow.execute and secret.manage
	targetRoleID := uuid.New()
	targetRole := &model.Role{
		ID:       targetRoleID,
		Name:     "WORKFLOW_MASTER",
		Scope:    model.RoleScopeCustomTenant,
		TenantID: &tenantID,
		Permissions: []model.Permission{
			{Name: authorization.PermTenantUserRead},
			{Name: authorization.PermWorkflowExecute},
		},
	}
	roleRepo.roles[targetRoleID] = targetRole

	svc, err := service.NewTenantUserService(userRepo, tenantRepo, roleRepo, roleAssignSvc)
	if err != nil {
		t.Fatalf("failed to create tenant user service: %v", err)
	}

	// Provisioning with target role must succeed without delegation restrictions
	member, err := svc.ProvisionTenantUser(context.Background(), tenantID, "newuser@example.com", "Password123!", targetRoleID)
	if err != nil {
		t.Fatalf("expected successful provisioning without delegation restriction, got %v", err)
	}
	if member.Email != "newuser@example.com" {
		t.Fatalf("expected email newuser@example.com, got %s", member.Email)
	}
}

func TestTenantUserService_AddTenantMember_SuccessAndDomainInvariants(t *testing.T) {
	userRepo := newMockUserRepository()
	tenantRepo := newMockTenantRepository()
	roleRepo := newMockRoleRepository()
	roleAssignRepo := newMockRoleAssignmentRepo()

	roleAssignSvc, err := service.NewRoleAssignmentService(roleAssignRepo, roleRepo, userRepo, tenantRepo)
	if err != nil {
		t.Fatalf("failed to create role assignment service: %v", err)
	}

	tenantID := uuid.New()
	tenantRepo.tenants[tenantID] = &model.Tenant{ID: tenantID, Status: "active"}

	targetUserID := uuid.New()
	userRepo.users[targetUserID] = &model.User{ID: targetUserID, Email: "existing@example.com", Status: "active"}

	roleID := uuid.New()
	roleRepo.roles[roleID] = &model.Role{
		ID:    roleID,
		Name:  "TENANT_USER",
		Scope: model.RoleScopeSystemTenant,
	}

	svc, err := service.NewTenantUserService(userRepo, tenantRepo, roleRepo, roleAssignSvc)
	if err != nil {
		t.Fatalf("failed to create tenant user service: %v", err)
	}

	// 1. Success: Valid member addition
	member, err := svc.AddTenantMember(context.Background(), tenantID, targetUserID, roleID)
	if err != nil {
		t.Fatalf("unexpected error adding member: %v", err)
	}
	if member.UserID != targetUserID {
		t.Fatalf("expected member user ID %s, got %s", targetUserID, member.UserID)
	}

	// 2. Privilege Escalation: cannot assign platform-scoped role to tenant
	platformRoleID := uuid.New()
	roleRepo.roles[platformRoleID] = &model.Role{
		ID:    platformRoleID,
		Name:  "PLATFORM_ADMIN",
		Scope: model.RoleScopePlatform,
	}
	_, err = svc.AddTenantMember(context.Background(), tenantID, targetUserID, platformRoleID)
	if !errors.Is(err, service.ErrPrivilegeEscalation) {
		t.Fatalf("expected ErrPrivilegeEscalation when assigning platform role to tenant, got %v", err)
	}

	// 3. Cross-Tenant: cannot assign custom role belonging to a different tenant
	otherTenantID := uuid.New()
	otherCustomRoleID := uuid.New()
	roleRepo.roles[otherCustomRoleID] = &model.Role{
		ID:       otherCustomRoleID,
		Name:     "OTHER_ROLE",
		Scope:    model.RoleScopeCustomTenant,
		TenantID: &otherTenantID,
	}
	_, err = svc.AddTenantMember(context.Background(), tenantID, targetUserID, otherCustomRoleID)
	if !errors.Is(err, service.ErrInvalidRoleForTenant) {
		t.Fatalf("expected ErrInvalidRoleForTenant for cross-tenant custom role, got %v", err)
	}
}

func TestTenantUserService_ProvisionTenantUser_DuplicateEmailConflict(t *testing.T) {
	userRepo := newMockUserRepository()
	tenantRepo := newMockTenantRepository()
	roleRepo := newMockRoleRepository()
	roleAssignRepo := newMockRoleAssignmentRepo()

	roleAssignSvc, err := service.NewRoleAssignmentService(roleAssignRepo, roleRepo, userRepo, tenantRepo)
	if err != nil {
		t.Fatalf("failed to create role assignment service: %v", err)
	}

	tenantID := uuid.New()
	tenantRepo.tenants[tenantID] = &model.Tenant{ID: tenantID, Status: "active"}

	roleID := uuid.New()
	roleRepo.roles[roleID] = &model.Role{
		ID:    roleID,
		Name:  "TENANT_USER",
		Scope: model.RoleScopeSystemTenant,
	}

	// Pre-existing user with same email
	existingID := uuid.New()
	userRepo.users[existingID] = &model.User{
		ID:     existingID,
		Email:  "duplicate@example.com",
		Status: "active",
	}

	svc, err := service.NewTenantUserService(userRepo, tenantRepo, roleRepo, roleAssignSvc)
	if err != nil {
		t.Fatalf("failed to create tenant user service: %v", err)
	}

	// Mock duplicate email return
	userRepo.CreateWithTenantRoleFunc = func(ctx context.Context, user *model.User, tID, rID uuid.UUID) error {
		return repository.ErrDuplicateEmail
	}

	_, err = svc.ProvisionTenantUser(context.Background(), tenantID, "duplicate@example.com", "Password123!", roleID)
	if !errors.Is(err, service.ErrUserAlreadyExists) {
		t.Fatalf("expected ErrUserAlreadyExists on duplicate email, got %v", err)
	}
}
