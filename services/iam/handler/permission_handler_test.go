package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/nooman57554/The_Orb/orb_libs/authorization"
	"github.com/nooman57554/The_Orb/services/iam/handler"
	"github.com/nooman57554/The_Orb/services/iam/model"
	"github.com/nooman57554/The_Orb/services/iam/repository"
	"github.com/nooman57554/The_Orb/services/iam/service"
)

type mockPermRepoForHandler struct {
	perms []model.Permission
}

func (m *mockPermRepoForHandler) ListAll(ctx context.Context) ([]model.Permission, error) {
	return m.perms, nil
}
func (m *mockPermRepoForHandler) GetByIDs(ctx context.Context, ids []uuid.UUID) ([]model.Permission, error) {
	return nil, nil
}
func (m *mockPermRepoForHandler) GetByName(ctx context.Context, name string) (*model.Permission, error) {
	for _, p := range m.perms {
		if p.Name == name {
			return &p, nil
		}
	}
	return nil, repository.ErrNotFound
}

type mockRoleRepoForPermHandler struct {
	repository.RoleRepository
}

func (m *mockRoleRepoForPermHandler) ListPlatform(ctx context.Context) ([]model.Role, error) {
	return nil, nil
}

func TestPermissionHandler_ListPermissions_Success(t *testing.T) {
	permRepo := &mockPermRepoForHandler{
		perms: []model.Permission{
			{ID: uuid.New(), Name: authorization.PermTenantUserRead, Scope: "tenant", Description: "Read users"},
			{ID: uuid.New(), Name: authorization.PermPlatformTenantCreate, Scope: "platform", Description: "Create tenants"},
		},
	}

	roleService, _ := service.NewRoleService(&mockRoleRepoForPermHandler{}, permRepo)
	h := handler.NewPermissionHandler(roleService)

	req := httptest.NewRequest(http.MethodGet, "/v1/permissions", nil)
	rec := httptest.NewRecorder()

	h.ListPermissions(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Permissions []struct {
			Name           string `json:"name"`
			TenantEligible bool   `json:"tenant_eligible"`
		} `json:"permissions"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if len(resp.Permissions) != 2 {
		t.Fatalf("expected 2 permissions, got %d", len(resp.Permissions))
	}
	for _, p := range resp.Permissions {
		if p.Name == authorization.PermTenantUserRead && !p.TenantEligible {
			t.Fatalf("expected PermTenantUserRead to be tenant eligible")
		}
		if p.Name == authorization.PermPlatformTenantCreate && p.TenantEligible {
			t.Fatalf("expected PermPlatformTenantCreate to NOT be tenant eligible")
		}
	}
}
