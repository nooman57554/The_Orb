package service_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nooman57554/The_Orb/services/iam/model"
	"github.com/nooman57554/The_Orb/services/iam/repository"
	"github.com/nooman57554/The_Orb/services/iam/service"
)

func TestNewRoleAssignmentService_ConstructorValidation(t *testing.T) {
	roleAssignRepo := newMockRoleAssignmentRepo()
	roleRepo := newMockRoleRepository()
	userRepo := newMockUserRepository()
	tenantRepo := newMockTenantRepository()

	t.Run("nil dependencies fail with error", func(t *testing.T) {
		if _, err := service.NewRoleAssignmentService(nil, roleRepo, userRepo, tenantRepo); err == nil {
			t.Fatal("expected error on nil roleAssignRepo")
		}
		if _, err := service.NewRoleAssignmentService(roleAssignRepo, nil, userRepo, tenantRepo); err == nil {
			t.Fatal("expected error on nil roleRepo")
		}
		if _, err := service.NewRoleAssignmentService(roleAssignRepo, roleRepo, nil, tenantRepo); err == nil {
			t.Fatal("expected error on nil userRepo")
		}
		if _, err := service.NewRoleAssignmentService(roleAssignRepo, roleRepo, userRepo, nil); err == nil {
			t.Fatal("expected error on nil tenantRepo")
		}
	})

	t.Run("all dependencies present succeeds", func(t *testing.T) {
		svc, err := service.NewRoleAssignmentService(roleAssignRepo, roleRepo, userRepo, tenantRepo)
		if err != nil || svc == nil {
			t.Fatalf("expected successful construction, got err: %v", err)
		}
	})
}

func TestRoleAssignmentService_PlatformScope(t *testing.T) {
	ctx := context.Background()
	adminActorID := uuid.MustParse("018f0000-0000-7000-8000-000000000001")
	targetUserID := uuid.MustParse("018f0000-0000-7000-8000-000000000002")
	platformRoleID := uuid.MustParse("018f0000-0000-7000-8000-000000000003")

	setupFixtures := func() (
		*mockRoleAssignmentRepo,
		*mockRoleRepository,
		*mockUserRepository,
		*mockTenantRepository,
		*service.RoleAssignmentService,
	) {
		assignRepo := newMockRoleAssignmentRepo()
		roleRepo := newMockRoleRepository()
		userRepo := newMockUserRepository()
		tenantRepo := newMockTenantRepository()
		svc, _ := service.NewRoleAssignmentService(assignRepo, roleRepo, userRepo, tenantRepo)
		return assignRepo, roleRepo, userRepo, tenantRepo, svc
	}

	t.Run("self modification rejected", func(t *testing.T) {
		_, _, _, _, svc := setupFixtures()
		err := svc.AssignRole(ctx, adminActorID, service.AssignRoleRequest{
			Scope:  service.AssignmentScopePlatform,
			UserID: adminActorID,
			RoleID: platformRoleID,
		})
		if !errors.Is(err, service.ErrCannotModifyOwnPlatformRole) {
			t.Fatalf("expected ErrCannotModifyOwnPlatformRole, got: %v", err)
		}

		err = svc.RemoveRole(ctx, adminActorID, service.RemoveRoleRequest{
			Scope:  service.AssignmentScopePlatform,
			UserID: adminActorID,
		})
		if !errors.Is(err, service.ErrCannotModifyOwnPlatformRole) {
			t.Fatalf("expected ErrCannotModifyOwnPlatformRole on remove, got: %v", err)
		}
	})

	t.Run("platform role validation and assignment success", func(t *testing.T) {
		assignRepo, roleRepo, userRepo, _, svc := setupFixtures()

		// Target user exists and active
		userRepo.users[targetUserID] = &model.User{ID: targetUserID, Status: "active"}
		// Platform role exists
		roleRepo.roles[platformRoleID] = &model.Role{
			ID:    platformRoleID,
			Name:  "PLATFORM_ADMIN",
			Scope: model.RoleScopePlatform,
		}

		err := svc.AssignPlatformRole(ctx, adminActorID, targetUserID, platformRoleID)
		if err != nil {
			t.Fatalf("expected assignment success, got: %v", err)
		}
		if assignRepo.platformAssignments[targetUserID] != platformRoleID {
			t.Fatal("expected platform assignment to be recorded")
		}
	})

	t.Run("assigning non-platform role to platform scope rejected", func(t *testing.T) {
		_, roleRepo, userRepo, _, svc := setupFixtures()
		tenantRoleID := uuid.New()
		userRepo.users[targetUserID] = &model.User{ID: targetUserID, Status: "active"}
		roleRepo.roles[tenantRoleID] = &model.Role{
			ID:    tenantRoleID,
			Name:  "TENANT_ADMIN",
			Scope: model.RoleScopeSystemTenant,
		}

		err := svc.AssignPlatformRole(ctx, adminActorID, targetUserID, tenantRoleID)
		if !errors.Is(err, service.ErrInvalidPlatformRole) {
			t.Fatalf("expected ErrInvalidPlatformRole, got: %v", err)
		}
	})

	t.Run("last platform admin cannot be demoted or removed", func(t *testing.T) {
		assignRepo, roleRepo, userRepo, _, svc := setupFixtures()
		userRepo.users[targetUserID] = &model.User{ID: targetUserID, Status: "active"}
		roleRepo.roles[platformRoleID] = &model.Role{
			ID:    platformRoleID,
			Name:  "PLATFORM_ADMIN",
			Scope: model.RoleScopePlatform,
		}
		otherRoleID := uuid.New()
		roleRepo.roles[otherRoleID] = &model.Role{
			ID:    otherRoleID,
			Name:  "PLATFORM_AUDITOR",
			Scope: model.RoleScopePlatform,
		}

		assignRepo.platformAssignments[targetUserID] = platformRoleID
		assignRepo.roles[platformRoleID] = roleRepo.roles[platformRoleID]
		assignRepo.roles[otherRoleID] = roleRepo.roles[otherRoleID]
		assignRepo.activePlatformAdmins = 1

		// Demote attempt
		err := svc.AssignPlatformRole(ctx, adminActorID, targetUserID, otherRoleID)
		if !errors.Is(err, service.ErrCannotRemoveLastPlatformAdmin) {
			t.Fatalf("expected ErrCannotRemoveLastPlatformAdmin on demote, got: %v", err)
		}

		// Remove attempt
		err = svc.RemovePlatformRole(ctx, adminActorID, targetUserID)
		if !errors.Is(err, service.ErrCannotRemoveLastPlatformAdmin) {
			t.Fatalf("expected ErrCannotRemoveLastPlatformAdmin on remove, got: %v", err)
		}
	})
}

func TestRoleAssignmentService_TenantScope(t *testing.T) {
	ctx := context.Background()
	tenantX := uuid.MustParse("018f0000-0000-7000-8000-000000000010")
	tenantY := uuid.MustParse("018f0000-0000-7000-8000-000000000020")
	ordinaryUser := uuid.MustParse("018f0000-0000-7000-8000-000000000030")
	systemTenantRoleID := uuid.MustParse("018f0000-0000-7000-8000-000000000040")

	setup := func() (
		*mockRoleAssignmentRepo,
		*mockRoleRepository,
		*mockUserRepository,
		*mockTenantRepository,
		*service.RoleAssignmentService,
	) {
		assignRepo := newMockRoleAssignmentRepo()
		roleRepo := newMockRoleRepository()
		userRepo := newMockUserRepository()
		tenantRepo := newMockTenantRepository()

		tenantRepo.tenants[tenantX] = &model.Tenant{ID: tenantX, Status: "active"}
		tenantRepo.tenants[tenantY] = &model.Tenant{ID: tenantY, Status: "active"}
		userRepo.users[ordinaryUser] = &model.User{ID: ordinaryUser, Status: "active"}

		roleRepo.roles[systemTenantRoleID] = &model.Role{
			ID:    systemTenantRoleID,
			Name:  "TENANT_USER",
			Scope: model.RoleScopeSystemTenant,
		}

		svc, _ := service.NewRoleAssignmentService(assignRepo, roleRepo, userRepo, tenantRepo)
		return assignRepo, roleRepo, userRepo, tenantRepo, svc
	}

	t.Run("assign built-in tenant role in tenant succeeds", func(t *testing.T) {
		assignRepo, _, _, _, svc := setup()
		err := svc.AssignTenantRole(ctx, tenantX, ordinaryUser, systemTenantRoleID)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if assignRepo.tenantAssignments[ordinaryUser][tenantX] != systemTenantRoleID {
			t.Fatal("expected tenant assignment in tenantX")
		}
	})

	t.Run("assign custom role owned by tenant succeeds", func(t *testing.T) {
		assignRepo, roleRepo, _, _, svc := setup()
		customRoleID := uuid.New()
		roleRepo.roles[customRoleID] = &model.Role{
			ID:       customRoleID,
			Name:     "CUSTOM_ANALYST",
			Scope:    model.RoleScopeCustomTenant,
			TenantID: &tenantX,
		}

		err := svc.AssignTenantRole(ctx, tenantX, ordinaryUser, customRoleID)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if assignRepo.tenantAssignments[ordinaryUser][tenantX] != customRoleID {
			t.Fatal("expected custom role assigned in tenantX")
		}
	})

	t.Run("assign role with permissions exceeding admin permissions succeeds (no delegation restrictions)", func(t *testing.T) {
		// Even if the target role contains high privileges like admin/execute,
		// there is no permission-subset delegation restriction. Any eligible tenant role can be assigned.
		assignRepo, roleRepo, _, _, svc := setup()
		superRoleID := uuid.New()
		roleRepo.roles[superRoleID] = &model.Role{
			ID:       superRoleID,
			Name:     "POWER_OPERATOR",
			Scope:    model.RoleScopeCustomTenant,
			TenantID: &tenantX,
		}

		err := svc.AssignTenantRole(ctx, tenantX, ordinaryUser, superRoleID)
		if err != nil {
			t.Fatalf("expected successful assignment without delegation restriction, got: %v", err)
		}
		if assignRepo.tenantAssignments[ordinaryUser][tenantX] != superRoleID {
			t.Fatal("expected power operator role assigned")
		}
	})

	t.Run("assign platform role to tenant user rejected", func(t *testing.T) {
		_, roleRepo, _, _, svc := setup()
		platRoleID := uuid.New()
		roleRepo.roles[platRoleID] = &model.Role{
			ID:    platRoleID,
			Name:  "PLATFORM_ADMIN",
			Scope: model.RoleScopePlatform,
		}

		err := svc.AssignTenantRole(ctx, tenantX, ordinaryUser, platRoleID)
		if !errors.Is(err, service.ErrPrivilegeEscalation) {
			t.Fatalf("expected ErrPrivilegeEscalation, got: %v", err)
		}
	})

	t.Run("assign custom role owned by another tenant rejected", func(t *testing.T) {
		_, roleRepo, _, _, svc := setup()
		customRoleY := uuid.New()
		roleRepo.roles[customRoleY] = &model.Role{
			ID:       customRoleY,
			Name:     "CUSTOM_Y",
			Scope:    model.RoleScopeCustomTenant,
			TenantID: &tenantY, // owned by tenant Y, not X
		}

		err := svc.AssignTenantRole(ctx, tenantX, ordinaryUser, customRoleY)
		if !errors.Is(err, service.ErrInvalidRoleForTenant) {
			t.Fatalf("expected ErrInvalidRoleForTenant, got: %v", err)
		}
	})

	t.Run("last active tenant admin protection", func(t *testing.T) {
		assignRepo, roleRepo, _, _, svc := setup()
		adminRoleID := uuid.New()
		roleRepo.roles[adminRoleID] = &model.Role{
			ID:    adminRoleID,
			Name:  "TENANT_ADMIN_RW",
			Scope: model.RoleScopeSystemTenant,
		}

		assignRepo.tenantAssignments[ordinaryUser] = map[uuid.UUID]uuid.UUID{
			tenantX: adminRoleID,
		}
		assignRepo.roles[adminRoleID] = roleRepo.roles[adminRoleID]
		assignRepo.roles[systemTenantRoleID] = roleRepo.roles[systemTenantRoleID]
		assignRepo.activeTenantAdmins[tenantX] = 1

		// Demote attempt
		err := svc.AssignTenantRole(ctx, tenantX, ordinaryUser, systemTenantRoleID)
		if !errors.Is(err, service.ErrCannotRemoveLastAdmin) {
			t.Fatalf("expected ErrCannotRemoveLastAdmin on demote, got: %v", err)
		}

		// Remove attempt
		err = svc.RemoveTenantRole(ctx, tenantX, ordinaryUser)
		if !errors.Is(err, service.ErrCannotRemoveLastAdmin) {
			t.Fatalf("expected ErrCannotRemoveLastAdmin on remove, got: %v", err)
		}
	})
}

func TestRoleAssignmentService_ReadOperations(t *testing.T) {
	ctx := context.Background()
	userID := uuid.New()
	tenantID := uuid.New()
	roleID := uuid.New()

	assignRepo := newMockRoleAssignmentRepo()
	roleRepo := newMockRoleRepository()
	userRepo := newMockUserRepository()
	tenantRepo := newMockTenantRepository()
	svc, _ := service.NewRoleAssignmentService(assignRepo, roleRepo, userRepo, tenantRepo)

	t.Run("GetPlatformRole success and not found", func(t *testing.T) {
		assignRepo.getPlatformRole = func(ctx context.Context, u uuid.UUID) (*model.Role, error) {
			if u == userID {
				return &model.Role{ID: roleID, Name: "AUDITOR"}, nil
			}
			return nil, repository.ErrNotFound
		}

		r, err := svc.GetPlatformRole(ctx, userID)
		if err != nil || r == nil || r.Name != "AUDITOR" {
			t.Fatalf("expected AUDITOR role, got %v, err: %v", r, err)
		}

		_, err = svc.GetPlatformRole(ctx, uuid.New())
		if !errors.Is(err, service.ErrRoleNotFound) {
			t.Fatalf("expected ErrRoleNotFound, got %v", err)
		}
	})

	t.Run("GetTenantRole success and not found", func(t *testing.T) {
		assignRepo.tenantAssignments[userID] = map[uuid.UUID]uuid.UUID{
			tenantID: roleID,
		}
		assignRepo.roles[roleID] = &model.Role{ID: roleID, Name: "TENANT_MEMBER"}

		r, err := svc.GetTenantRole(ctx, userID, tenantID)
		if err != nil || r == nil || r.Name != "TENANT_MEMBER" {
			t.Fatalf("expected TENANT_MEMBER role, got %v, err: %v", r, err)
		}

		_, err = svc.GetTenantRole(ctx, uuid.New(), tenantID)
		if !errors.Is(err, service.ErrMemberNotFound) {
			t.Fatalf("expected ErrMemberNotFound, got %v", err)
		}
	})

	t.Run("ListUsersByRole delegates to repo", func(t *testing.T) {
		assignRepo.listUsersByTenantRole = func(ctx context.Context, tID, rID uuid.UUID) ([]model.TenantMemberRecord, error) {
			return []model.TenantMemberRecord{
				{UserID: userID, Email: "user@example.com", JoinedAt: time.Now()},
			}, nil
		}

		members, err := svc.ListUsersByRole(ctx, tenantID, roleID)
		if err != nil || len(members) != 1 || members[0].Email != "user@example.com" {
			t.Fatalf("expected 1 member record, got %v, err: %v", members, err)
		}
	})
}
