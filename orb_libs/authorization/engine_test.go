package authorization

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nooman57554/The_Orb/orb_libs/identity"
)

func makeTestSnapshot(version int64, createdAt time.Time) *PolicySnapshot {
	tenantA := "01a00000-0000-7000-8000-000000000001"
	tenantB := "01a00000-0000-7000-8000-000000000002"
	tenantInactive := "01a00000-0000-7000-8000-000000000099"

	userPlatformAdmin := "01a00000-0000-7000-8000-000000000010"
	userTenantAdminA := "01a00000-0000-7000-8000-000000000020"
	userTenantMemberA := "01a00000-0000-7000-8000-000000000030"
	userInactive := "01a00000-0000-7000-8000-000000000040"

	rolePlatformAdminID := "01a00000-0000-7000-8000-000000000100"
	roleTenantAdminRWID := "01a00000-0000-7000-8000-000000000200"
	roleTenantUserID := "01a00000-0000-7000-8000-000000000300"
	roleCustomTenantAID := "01a00000-0000-7000-8000-000000000400"

	data := SnapshotData{
		Version:   version,
		CreatedAt: createdAt,
		Users: map[string]UserPolicy{
			userPlatformAdmin: {Active: true},
			userTenantAdminA:  {Active: true},
			userTenantMemberA: {Active: true},
			userInactive:      {Active: false},
		},
		Tenants: map[string]TenantPolicy{
			tenantA:        {Active: true},
			tenantB:        {Active: true},
			tenantInactive: {Active: false},
		},
		PlatformAssignments: map[string]string{
			userPlatformAdmin: rolePlatformAdminID,
		},
		TenantAssignments: map[string]map[string]string{
			userTenantAdminA: {
				tenantA:        roleTenantAdminRWID,
				tenantInactive: roleTenantAdminRWID,
			},
			userTenantMemberA: {
				tenantA: roleTenantUserID,
			},
		},
		Roles: map[string]RolePolicy{
			rolePlatformAdminID: {
				ID:    rolePlatformAdminID,
				Name:  "PLATFORM_ADMIN",
				Scope: RoleScopePlatform,
				Permissions: []string{
					PermPlatformTenantList,
					PermPlatformTenantRead,
					PermPlatformTenantCreate,
					PermPlatformRoleAssign,
					PermPlatformUserCreate,
					PermPlatformUserRead,
					PermPlatformRoleRead,
				},
			},
			roleTenantAdminRWID: {
				ID:    roleTenantAdminRWID,
				Name:  "TENANT_ADMIN_RW",
				Scope: RoleScopeSystemTenant,
				Permissions: []string{
					PermTenantRead,
					PermTenantUserRead,
					PermTenantUserCreate,
					PermTenantUserAssignRole,
					PermTenantUserRemove,
					PermTenantRoleRead,
					PermTenantRoleCreate,
					PermWorkflowRead,
				},
			},
			roleTenantUserID: {
				ID:    roleTenantUserID,
				Name:  "TENANT_USER",
				Scope: RoleScopeSystemTenant,
				Permissions: []string{
					PermTenantRead,
					PermTenantUserRead,
				},
			},
			roleCustomTenantAID: {
				ID:       roleCustomTenantAID,
				Name:     "CUSTOM_A",
				Scope:    RoleScopeCustomTenant,
				TenantID: &tenantA,
				Permissions: []string{
					PermTenantRead,
				},
			},
		},
		Permissions: map[string]PermissionDefinition{
			PermPlatformTenantList:   {Name: PermPlatformTenantList, Scope: ScopePlatform},
			PermPlatformTenantRead:   {Name: PermPlatformTenantRead, Scope: ScopePlatform},
			PermPlatformTenantCreate: {Name: PermPlatformTenantCreate, Scope: ScopePlatform},
			PermPlatformRoleAssign:   {Name: PermPlatformRoleAssign, Scope: ScopePlatform},
			PermPlatformUserCreate:   {Name: PermPlatformUserCreate, Scope: ScopePlatform},
			PermPlatformUserRead:     {Name: PermPlatformUserRead, Scope: ScopePlatform},
			PermPlatformRoleRead:     {Name: PermPlatformRoleRead, Scope: ScopePlatform},

			PermTenantRead:            {Name: PermTenantRead, Scope: ScopeTenant},
			PermTenantUserRead:        {Name: PermTenantUserRead, Scope: ScopeTenant},
			PermTenantUserCreate:      {Name: PermTenantUserCreate, Scope: ScopeTenant},
			PermTenantUserAssignRole:  {Name: PermTenantUserAssignRole, Scope: ScopeTenant},
			PermTenantUserRemove:      {Name: PermTenantUserRemove, Scope: ScopeTenant},
			PermTenantRoleRead:        {Name: PermTenantRoleRead, Scope: ScopeTenant},
			PermTenantRoleCreate:      {Name: PermTenantRoleCreate, Scope: ScopeTenant},
			PermTenantRoleAssignPerms: {Name: PermTenantRoleAssignPerms, Scope: ScopeTenant},
			PermWorkflowRead:          {Name: PermWorkflowRead, Scope: ScopeTenant},
		},
	}

	snap, err := NewPolicySnapshot(data)
	if err != nil {
		panic(err)
	}
	return snap
}

func TestLocalEngine_PlatformPermissions(t *testing.T) {
	ctx := context.Background()
	holder := NewSnapshotHolder()
	snapshot := makeTestSnapshot(1, time.Now())
	if err := holder.Set(snapshot); err != nil {
		t.Fatalf("set snapshot: %v", err)
	}

	engine := NewLocalEngine(holder)

	adminUUID := uuid.MustParse("01a00000-0000-7000-8000-000000000010")
	tenantUserUUID := uuid.MustParse("01a00000-0000-7000-8000-000000000020")

	adminPrincipal := &identity.Principal{
		UserID:    adminUUID,
		SessionID: uuid.New(),
		TokenID:   uuid.New(),
	}

	tenantUserPrincipal := &identity.Principal{
		UserID:    tenantUserUUID,
		SessionID: uuid.New(),
		TokenID:   uuid.New(),
	}

	// 1. Platform permission allowed for platform admin
	d, err := engine.Authorize(ctx, AuthorizationRequest{
		Principal:  adminPrincipal,
		Permission: PermPlatformTenantList,
	})
	if err != nil || !d.Allowed || d.Reason != ReasonAllowed {
		t.Errorf("expected allowed for platform admin on platform.tenant.list, got: %+v, err: %v", d, err)
	}

	// 2. Platform permission denied for user without platform role
	d, err = engine.Authorize(ctx, AuthorizationRequest{
		Principal:  tenantUserPrincipal,
		Permission: PermPlatformTenantList,
	})
	if err != nil || d.Allowed || d.Reason != ReasonNoPlatformRole {
		t.Errorf("expected denied (no platform role) for tenant user on platform permission, got: %+v, err: %v", d, err)
	}

	// 3. Dedicated global user creation permission: catalog scope & role isolation
	if scope, ok := ScopeOf(PermPlatformUserCreate); !ok || scope != ScopePlatform {
		t.Fatalf("expected PermPlatformUserCreate to be platform-scoped in CanonicalCatalog, got scope=%q ok=%v", scope, ok)
	}

	d, err = engine.Authorize(ctx, AuthorizationRequest{
		Principal:  adminPrincipal,
		Permission: PermPlatformUserCreate,
	})
	if err != nil || !d.Allowed || d.Reason != ReasonAllowed {
		t.Errorf("expected platform admin allowed on platform.user.create, got: %+v, err: %v", d, err)
	}

	d, err = engine.Authorize(ctx, AuthorizationRequest{
		Principal:  tenantUserPrincipal,
		Permission: PermPlatformUserCreate,
	})
	if err != nil || d.Allowed || d.Reason != ReasonNoPlatformRole {
		t.Errorf("expected tenant admin denied on platform.user.create, got: %+v, err: %v", d, err)
	}
}

func TestLocalEngine_TenantPermissions(t *testing.T) {
	ctx := context.Background()
	holder := NewSnapshotHolder()
	snapshot := makeTestSnapshot(1, time.Now())
	if err := holder.Set(snapshot); err != nil {
		t.Fatalf("set snapshot: %v", err)
	}

	engine := NewLocalEngine(holder)

	tenantAdminUUID := uuid.MustParse("01a00000-0000-7000-8000-000000000020")
	tenantMemberUUID := uuid.MustParse("01a00000-0000-7000-8000-000000000030")
	tenantA := "01a00000-0000-7000-8000-000000000001"
	tenantB := "01a00000-0000-7000-8000-000000000002"

	tenantAdminPrincipal := &identity.Principal{
		UserID:    tenantAdminUUID,
		SessionID: uuid.New(),
		TokenID:   uuid.New(),
	}
	tenantMemberPrincipal := &identity.Principal{
		UserID:    tenantMemberUUID,
		SessionID: uuid.New(),
		TokenID:   uuid.New(),
	}

	// 1. Tenant admin can assign roles in own tenant
	d, err := engine.Authorize(ctx, AuthorizationRequest{
		Principal:  tenantAdminPrincipal,
		Permission: PermTenantUserAssignRole,
		TenantID:   tenantA,
	})
	if err != nil || !d.Allowed || d.Reason != ReasonAllowed {
		t.Errorf("expected allowed in Tenant A, got: %+v, err: %v", d, err)
	}

	// 2. Cross-tenant isolation: Tenant A admin cannot assign roles in Tenant B
	d, err = engine.Authorize(ctx, AuthorizationRequest{
		Principal:  tenantAdminPrincipal,
		Permission: PermTenantUserAssignRole,
		TenantID:   tenantB,
	})
	if err != nil || d.Allowed || d.Reason != ReasonNoTenantRole {
		t.Errorf("expected denied (no tenant role in B), got: %+v, err: %v", d, err)
	}

	// 3. Normal tenant member cannot assign roles in own tenant
	d, err = engine.Authorize(ctx, AuthorizationRequest{
		Principal:  tenantMemberPrincipal,
		Permission: PermTenantUserAssignRole,
		TenantID:   tenantA,
	})
	if err != nil || d.Allowed || d.Reason != ReasonMissingPermission {
		t.Errorf("expected normal member denied assigning roles, got: %+v, err: %v", d, err)
	}

	// 4. Missing tenant scope for tenant-scoped permission
	d, err = engine.Authorize(ctx, AuthorizationRequest{
		Principal:  tenantAdminPrincipal,
		Permission: PermTenantUserCreate,
		TenantID:   "",
	})
	if err != nil || d.Allowed || d.Reason != ReasonMissingTenantScope {
		t.Errorf("expected missing tenant scope denial, got: %+v, err: %v", d, err)
	}
}

func TestLocalEngine_PlatformAdminTenantManagementAuthority(t *testing.T) {
	ctx := context.Background()
	holder := NewSnapshotHolder()
	snapshot := makeTestSnapshot(1, time.Now())
	if err := holder.Set(snapshot); err != nil {
		t.Fatalf("set snapshot: %v", err)
	}

	engine := NewLocalEngine(holder)

	adminUUID := uuid.MustParse("01a00000-0000-7000-8000-000000000010")
	tenantA := "01a00000-0000-7000-8000-000000000001"
	tenantB := "01a00000-0000-7000-8000-000000000002"

	adminPrincipal := &identity.Principal{
		UserID:    adminUUID,
		SessionID: uuid.New(),
		TokenID:   uuid.New(),
	}

	// 1. Platform admin CAN manage tenant role assignments in any tenant without membership
	d, err := engine.Authorize(ctx, AuthorizationRequest{
		Principal:  adminPrincipal,
		Permission: PermTenantUserAssignRole,
		TenantID:   tenantA,
	})
	if err != nil || !d.Allowed || d.Reason != ReasonAllowed {
		t.Errorf("expected platform admin allowed to assign roles in tenantA, got: %+v, err: %v", d, err)
	}

	d, err = engine.Authorize(ctx, AuthorizationRequest{
		Principal:  adminPrincipal,
		Permission: PermTenantUserAssignRole,
		TenantID:   tenantB,
	})
	if err != nil || !d.Allowed || d.Reason != ReasonAllowed {
		t.Errorf("expected platform admin allowed to assign roles in tenantB, got: %+v, err: %v", d, err)
	}

	// 2. Platform admin CANNOT access sensitive tenant business data (workflows, agents)
	d, err = engine.Authorize(ctx, AuthorizationRequest{
		Principal:  adminPrincipal,
		Permission: PermWorkflowRead,
		TenantID:   tenantA,
	})
	if err != nil || d.Allowed || d.Reason != ReasonNoTenantRole {
		t.Errorf("expected platform admin denied access to tenant workflow business data, got: %+v, err: %v", d, err)
	}
}

func TestLocalEngine_MissingUserDenied(t *testing.T) {
	ctx := context.Background()
	holder := NewSnapshotHolder()
	snapshot := makeTestSnapshot(1, time.Now())
	if err := holder.Set(snapshot); err != nil {
		t.Fatalf("set snapshot: %v", err)
	}

	engine := NewLocalEngine(holder)

	unknownUserUUID := uuid.MustParse("01a00000-0000-7000-8000-000000000999")
	principal := &identity.Principal{
		UserID:    unknownUserUUID,
		SessionID: uuid.New(),
		TokenID:   uuid.New(),
	}

	// User absent from snapshot must be denied
	d, err := engine.Authorize(ctx, AuthorizationRequest{
		Principal:  principal,
		Permission: PermPlatformTenantList,
	})
	if err != nil || d.Allowed || d.Reason != ReasonUserInactive {
		t.Errorf("expected missing user denied, got: %+v, err: %v", d, err)
	}
}

func TestLocalEngine_MissingTenantDenied(t *testing.T) {
	ctx := context.Background()
	holder := NewSnapshotHolder()
	snapshot := makeTestSnapshot(1, time.Now())
	if err := holder.Set(snapshot); err != nil {
		t.Fatalf("set snapshot: %v", err)
	}

	engine := NewLocalEngine(holder)

	adminUUID := uuid.MustParse("01a00000-0000-7000-8000-000000000010")
	principal := &identity.Principal{
		UserID:    adminUUID,
		SessionID: uuid.New(),
		TokenID:   uuid.New(),
	}

	nonExistentTenant := "01a00000-0000-7000-8000-000000000888"

	// Tenant absent from snapshot must be denied
	d, err := engine.Authorize(ctx, AuthorizationRequest{
		Principal:  principal,
		Permission: PermTenantUserAssignRole,
		TenantID:   nonExistentTenant,
	})
	if err != nil || d.Allowed || d.Reason != ReasonTenantInactive {
		t.Errorf("expected missing tenant denied with ReasonTenantInactive, got: %+v, err: %v", d, err)
	}
}

func TestLocalEngine_SelfProfileOwnership(t *testing.T) {
	ctx := context.Background()
	holder := NewSnapshotHolder()
	snapshot := makeTestSnapshot(1, time.Now())
	if err := holder.Set(snapshot); err != nil {
		t.Fatalf("set snapshot: %v", err)
	}

	engine := NewLocalEngine(holder)

	memberUUID := uuid.MustParse("01a00000-0000-7000-8000-000000000030")
	tenantA := "01a00000-0000-7000-8000-000000000001"
	tenantB := "01a00000-0000-7000-8000-000000000002"

	memberPrincipal := &identity.Principal{
		UserID:    memberUUID,
		SessionID: uuid.New(),
		TokenID:   uuid.New(),
	}

	// 1. Platform self-profile read allowed for own user ID
	d, err := engine.Authorize(ctx, AuthorizationRequest{
		Principal:    memberPrincipal,
		Permission:   PermPlatformUserRead,
		ResourceType: "user",
		ResourceID:   memberUUID.String(),
	})
	if err != nil || !d.Allowed || d.Reason != ReasonAllowed {
		t.Errorf("expected platform self-profile allowed, got: %+v, err: %v", d, err)
	}

	// 2. Tenant self-profile read in Tenant A (where user IS a member): Allowed
	d, err = engine.Authorize(ctx, AuthorizationRequest{
		Principal:    memberPrincipal,
		Permission:   PermTenantUserRead,
		TenantID:     tenantA,
		ResourceType: "user",
		ResourceID:   memberUUID.String(),
	})
	if err != nil || !d.Allowed || d.Reason != ReasonAllowed {
		t.Errorf("expected tenant self-profile allowed in tenantA, got: %+v, err: %v", d, err)
	}

	// 3. Tenant self-profile read in Tenant B (where user is NOT a member): Denied!
	// Self-profile cannot bypass tenant membership checks!
	d, err = engine.Authorize(ctx, AuthorizationRequest{
		Principal:    memberPrincipal,
		Permission:   PermTenantUserRead,
		TenantID:     tenantB,
		ResourceType: "user",
		ResourceID:   memberUUID.String(),
	})
	if err != nil || d.Allowed || d.Reason != ReasonNoTenantRole {
		t.Errorf("expected self-profile in non-member tenant denied, got: %+v, err: %v", d, err)
	}
}

func TestLocalEngine_FailClosedPolicyUnavailableAndStale(t *testing.T) {
	ctx := context.Background()
	holder := NewSnapshotHolder() // empty

	engine := NewLocalEngine(holder, EngineConfig{
		MaxPolicyAge: 10 * time.Minute,
	})

	principal := &identity.Principal{
		UserID:    uuid.New(),
		SessionID: uuid.New(),
		TokenID:   uuid.New(),
	}

	// 1. Unavailable snapshot fails closed
	d, err := engine.Authorize(ctx, AuthorizationRequest{
		Principal:  principal,
		Permission: PermPlatformTenantList,
	})
	if err == nil || d.Allowed || d.Reason != ReasonPolicyUnavailable {
		t.Errorf("expected fail-closed on unavailable policy, got: %+v, err: %v", d, err)
	}

	// 2. Stale snapshot fails closed
	staleSnapshot := makeTestSnapshot(1, time.Now().Add(-1*time.Hour))
	if err := holder.Set(staleSnapshot); err != nil {
		t.Fatalf("set stale snapshot: %v", err)
	}

	d, err = engine.Authorize(ctx, AuthorizationRequest{
		Principal:  principal,
		Permission: PermPlatformTenantList,
	})
	if err == nil || d.Allowed || d.Reason != ReasonPolicyStale {
		t.Errorf("expected fail-closed on stale policy, got: %+v, err: %v", d, err)
	}
}

func TestSnapshotHolder_ImmutabilityAndValidation(t *testing.T) {
	snap := makeTestSnapshot(1, time.Now())

	// Verify deep copy / immutability
	role, ok := snap.GetRole("01a00000-0000-7000-8000-000000000100")
	if !ok {
		t.Fatal("expected test role to exist in snapshot")
	}
	// Modifying the returned role permissions slice must not alter snapshot
	role.Permissions[0] = "MODIFIED"
	role2, _ := snap.GetRole("01a00000-0000-7000-8000-000000000100")
	if role2.Permissions[0] == "MODIFIED" {
		t.Fatal("mutation of returned role permissions altered active snapshot!")
	}

	// Incomplete snapshot validation checks
	t.Run("nil users map rejected", func(t *testing.T) {
		_, err := NewPolicySnapshot(SnapshotData{
			Version:   1,
			CreatedAt: time.Now(),
		})
		if !errors.Is(err, ErrInvalidSnapshot) {
			t.Fatalf("expected ErrInvalidSnapshot on nil maps, got %v", err)
		}
	})

	t.Run("missing role reference in assignment rejected", func(t *testing.T) {
		validData := SnapshotData{
			Version:   1,
			CreatedAt: time.Now(),
			Users: map[string]UserPolicy{
				"01a00000-0000-7000-8000-000000000010": {Active: true},
			},
			Tenants: map[string]TenantPolicy{
				"01a00000-0000-7000-8000-000000000001": {Active: true},
			},
			PlatformAssignments: map[string]string{
				"01a00000-0000-7000-8000-000000000010": "01a00000-0000-7000-8000-000000000999", // missing role
			},
			TenantAssignments: map[string]map[string]string{},
			Roles:             map[string]RolePolicy{},
			Permissions:       map[string]PermissionDefinition{},
		}
		_, err := NewPolicySnapshot(validData)
		if !errors.Is(err, ErrInvalidSnapshot) {
			t.Fatalf("expected ErrInvalidSnapshot for missing role reference, got %v", err)
		}
	})

	t.Run("cross-tenant custom role assignment rejected", func(t *testing.T) {
		tenantA := "01a00000-0000-7000-8000-000000000001"
		tenantB := "01a00000-0000-7000-8000-000000000002"
		customRoleID := "01a00000-0000-7000-8000-000000000500"
		user1 := "01a00000-0000-7000-8000-000000000010"

		data := SnapshotData{
			Version:   1,
			CreatedAt: time.Now(),
			Users:     map[string]UserPolicy{user1: {Active: true}},
			Tenants:   map[string]TenantPolicy{tenantA: {Active: true}, tenantB: {Active: true}},
			PlatformAssignments: map[string]string{},
			TenantAssignments: map[string]map[string]string{
				user1: {tenantB: customRoleID}, // Assigned in tenant B, but role owned by tenant A!
			},
			Roles: map[string]RolePolicy{
				customRoleID: {
					ID:       customRoleID,
					Name:     "CUSTOM_A",
					Scope:    RoleScopeCustomTenant,
					TenantID: &tenantA,
				},
			},
			Permissions: map[string]PermissionDefinition{},
		}
		_, err := NewPolicySnapshot(data)
		if !errors.Is(err, ErrInvalidSnapshot) {
			t.Fatalf("expected ErrInvalidSnapshot on cross-tenant custom role assignment, got %v", err)
		}
	})
}

func TestSnapshotHolder_Concurrency(t *testing.T) {
	holder := NewSnapshotHolder()
	snapV1 := makeTestSnapshot(1, time.Now())
	_ = holder.Set(snapV1)

	engine := NewLocalEngine(holder)

	adminUUID := uuid.MustParse("01a00000-0000-7000-8000-000000000010")
	principal := &identity.Principal{
		UserID:    adminUUID,
		SessionID: uuid.New(),
		TokenID:   uuid.New(),
	}

	var wg sync.WaitGroup
	ctx := context.Background()

	// Concurrent readers
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				_, _ = engine.Authorize(ctx, AuthorizationRequest{
					Principal:  principal,
					Permission: PermPlatformTenantList,
				})
			}
		}()
	}

	// Concurrent atomic writers
	for i := 2; i <= 20; i++ {
		v := int64(i)
		wg.Add(1)
		go func(ver int64) {
			defer wg.Done()
			snap := makeTestSnapshot(ver, time.Now())
			_ = holder.Set(snap)
		}(v)
	}

	wg.Wait()

	if !holder.IsReady() {
		t.Errorf("expected holder to be ready after concurrent operations")
	}
}
