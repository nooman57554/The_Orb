package handler

import (
	"net/http"
	"time"

	"github.com/nooman57554/The_Orb/orb_libs/httpx"
	"github.com/nooman57554/The_Orb/services/iam/service"
)

type PermissionHandler struct {
	roleService *service.RoleService
}

func NewPermissionHandler(roleService *service.RoleService) *PermissionHandler {
	return &PermissionHandler{
		roleService: roleService,
	}
}

type permissionItemResponse struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Description    string `json:"description"`
	TenantEligible bool   `json:"tenant_eligible"`
	CreatedAt      string `json:"created_at"`
}

type listPermissionsResponse struct {
	Permissions []permissionItemResponse `json:"permissions"`
}

// ListPermissions lists all permissions in the catalog.
// Route-level authorization is enforced by the shared authorizer middleware.
func (h *PermissionHandler) ListPermissions(w http.ResponseWriter, r *http.Request) {
	perms, err := h.roleService.ListPermissions(r.Context())
	if err != nil {
		httpx.WriteProblem(
			w,
			http.StatusInternalServerError,
			"Internal Server Error",
			"An unexpected error occurred.",
		)
		return
	}

	items := make([]permissionItemResponse, len(perms))
	for i, p := range perms {
		items[i] = permissionItemResponse{
			ID:             p.ID.String(),
			Name:           p.Name,
			Description:    p.Description,
			TenantEligible: p.Scope == "tenant",
			CreatedAt:      p.CreatedAt.Format(time.RFC3339),
		}
	}

	writeJSON(w, http.StatusOK, listPermissionsResponse{
		Permissions: items,
	})
}
