package handler

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nooman57554/The_Orb/orb_libs/httpx"
	"github.com/nooman57554/The_Orb/orb_libs/identity"
	"github.com/nooman57554/The_Orb/services/iam/model"
	"github.com/nooman57554/The_Orb/services/iam/repository"
	"github.com/nooman57554/The_Orb/services/iam/service"
)

type RoleHandler struct {
	roleService       *service.RoleService
	roleAssignService *service.RoleAssignmentService
}

func NewRoleHandler(
	roleService *service.RoleService,
	roleAssignService *service.RoleAssignmentService,
) *RoleHandler {
	return &RoleHandler{
		roleService:       roleService,
		roleAssignService: roleAssignService,
	}
}

type rolePermissionResponse struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

type roleResponse struct {
	ID          string                   `json:"id"`
	Name        string                   `json:"name"`
	Scope       string                   `json:"scope"`
	TenantID    *string                  `json:"tenant_id,omitempty"`
	Description string                   `json:"description"`
	Permissions []rolePermissionResponse `json:"permissions,omitempty"`
	CreatedAt   string                   `json:"created_at"`
	UpdatedAt   string                   `json:"updated_at"`
}

type createRoleRequest struct {
	Name          string   `json:"name"`
	Description   string   `json:"description"`
	PermissionIDs []string `json:"permission_ids"`
}

type updateRoleRequest struct {
	Name          string   `json:"name"`
	Description   string   `json:"description"`
	PermissionIDs []string `json:"permission_ids"`
}

type assignPlatformRoleRequest struct {
	RoleID string `json:"role_id"`
}

func formatRole(r *model.Role) roleResponse {
	var tenantID *string
	if r.TenantID != nil && *r.TenantID != uuid.Nil {
		s := r.TenantID.String()
		tenantID = &s
	}

	perms := make([]rolePermissionResponse, len(r.Permissions))
	for i, p := range r.Permissions {
		perms[i] = rolePermissionResponse{
			ID:          p.ID.String(),
			Name:        p.Name,
			Description: p.Description,
		}
	}

	return roleResponse{
		ID:          r.ID.String(),
		Name:        r.Name,
		Scope:       r.Scope,
		TenantID:    tenantID,
		Description: r.Description,
		Permissions: perms,
		CreatedAt:   r.CreatedAt.Format(time.RFC3339),
		UpdatedAt:   r.UpdatedAt.Format(time.RFC3339),
	}
}

func (h *RoleHandler) ListPlatformRoles(w http.ResponseWriter, r *http.Request) {
	roles, err := h.roleService.ListPlatformRoles(r.Context())
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "An unexpected error occurred.")
		return
	}

	items := make([]roleResponse, len(roles))
	for i := range roles {
		items[i] = formatRole(&roles[i])
	}

	writeJSON(w, http.StatusOK, struct {
		Roles []roleResponse `json:"roles"`
	}{Roles: items})
}

func (h *RoleHandler) ListTenantRoles(w http.ResponseWriter, r *http.Request) {
	tenantID, err := uuid.Parse(r.PathValue("tenantID"))
	if err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "Invalid Request", "Tenant ID must be a valid UUID.")
		return
	}

	roles, err := h.roleService.ListTenantRoles(r.Context(), tenantID)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "An unexpected error occurred.")
		return
	}

	items := make([]roleResponse, len(roles))
	for i := range roles {
		items[i] = formatRole(&roles[i])
	}

	writeJSON(w, http.StatusOK, struct {
		Roles []roleResponse `json:"roles"`
	}{Roles: items})
}

func (h *RoleHandler) GetTenantRole(w http.ResponseWriter, r *http.Request) {
	tenantID, err := uuid.Parse(r.PathValue("tenantID"))
	if err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "Invalid Request", "Tenant ID must be a valid UUID.")
		return
	}
	roleID, err := uuid.Parse(r.PathValue("roleID"))
	if err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "Invalid Request", "Role ID must be a valid UUID.")
		return
	}

	role, err := h.roleService.GetTenantRole(r.Context(), tenantID, roleID)
	if err != nil {
		if errors.Is(err, service.ErrRoleNotFound) {
			httpx.WriteProblem(w, http.StatusNotFound, "Role Not Found", "The requested role was not found.")
			return
		}
		httpx.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "An unexpected error occurred.")
		return
	}

	writeJSON(w, http.StatusOK, formatRole(role))
}

func (h *RoleHandler) CreateCustomTenantRole(w http.ResponseWriter, r *http.Request) {
	tenantID, err := uuid.Parse(r.PathValue("tenantID"))
	if err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "Invalid Request", "Tenant ID must be a valid UUID.")
		return
	}

	var req createRoleRequest
	if err := decodeJSON(w, r, &req); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "Invalid Request", "Request body must contain valid JSON.")
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		httpx.WriteProblem(w, http.StatusBadRequest, "Invalid Request", "Role name cannot be empty.")
		return
	}

	var permIDs []uuid.UUID
	if len(req.PermissionIDs) > 0 {
		permIDs = make([]uuid.UUID, 0, len(req.PermissionIDs))
		for _, pidStr := range req.PermissionIDs {
			pid, err := uuid.Parse(strings.TrimSpace(pidStr))
			if err != nil {
				httpx.WriteProblem(w, http.StatusBadRequest, "Invalid Request", "permission_ids must contain valid UUIDs.")
				return
			}
			permIDs = append(permIDs, pid)
		}
	}

	role, err := h.roleService.CreateCustomTenantRole(r.Context(), tenantID, name, req.Description, permIDs)
	if err != nil {
		switch {
		case errors.Is(err, repository.ErrDuplicateRoleName):
			httpx.WriteProblem(w, http.StatusConflict, "Role Already Exists", "A role with this name already exists in this tenant.")
		case errors.Is(err, service.ErrPrivilegeEscalation):
			httpx.WriteProblem(w, http.StatusForbidden, "Forbidden", "Platform permissions cannot be assigned to custom tenant roles.")
		case errors.Is(err, service.ErrInvalidPermissionScope):
			httpx.WriteProblem(w, http.StatusBadRequest, "Invalid Request", "One or more permissions do not exist or are invalid.")
		default:
			httpx.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "An unexpected error occurred.")
		}
		return
	}

	writeJSON(w, http.StatusCreated, formatRole(role))
}

func (h *RoleHandler) UpdateCustomTenantRole(w http.ResponseWriter, r *http.Request) {
	tenantID, err := uuid.Parse(r.PathValue("tenantID"))
	if err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "Invalid Request", "Tenant ID must be a valid UUID.")
		return
	}
	roleID, err := uuid.Parse(r.PathValue("roleID"))
	if err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "Invalid Request", "Role ID must be a valid UUID.")
		return
	}

	var req updateRoleRequest
	if err := decodeJSON(w, r, &req); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "Invalid Request", "Request body must contain valid JSON.")
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		httpx.WriteProblem(w, http.StatusBadRequest, "Invalid Request", "Role name cannot be empty.")
		return
	}

	var permIDs []uuid.UUID
	if req.PermissionIDs != nil {
		permIDs = make([]uuid.UUID, 0, len(req.PermissionIDs))
		for _, pidStr := range req.PermissionIDs {
			pid, err := uuid.Parse(strings.TrimSpace(pidStr))
			if err != nil {
				httpx.WriteProblem(w, http.StatusBadRequest, "Invalid Request", "permission_ids must contain valid UUIDs.")
				return
			}
			permIDs = append(permIDs, pid)
		}
	}

	role, err := h.roleService.UpdateCustomTenantRole(r.Context(), tenantID, roleID, name, req.Description, permIDs)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrRoleNotFound):
			httpx.WriteProblem(w, http.StatusNotFound, "Role Not Found", "The requested custom role was not found.")
		case errors.Is(err, repository.ErrDuplicateRoleName):
			httpx.WriteProblem(w, http.StatusConflict, "Role Already Exists", "A role with this name already exists in this tenant.")
		case errors.Is(err, service.ErrPrivilegeEscalation):
			httpx.WriteProblem(w, http.StatusForbidden, "Forbidden", "Platform permissions cannot be assigned to custom tenant roles.")
		case errors.Is(err, service.ErrInvalidPermissionScope):
			httpx.WriteProblem(w, http.StatusBadRequest, "Invalid Request", "One or more permissions do not exist or are invalid.")
		default:
			httpx.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "An unexpected error occurred.")
		}
		return
	}

	writeJSON(w, http.StatusOK, formatRole(role))
}

func (h *RoleHandler) DeleteCustomTenantRole(w http.ResponseWriter, r *http.Request) {
	tenantID, err := uuid.Parse(r.PathValue("tenantID"))
	if err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "Invalid Request", "Tenant ID must be a valid UUID.")
		return
	}
	roleID, err := uuid.Parse(r.PathValue("roleID"))
	if err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "Invalid Request", "Role ID must be a valid UUID.")
		return
	}

	err = h.roleService.DeleteCustomTenantRole(r.Context(), tenantID, roleID)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrRoleNotFound):
			httpx.WriteProblem(w, http.StatusNotFound, "Role Not Found", "The requested custom role was not found.")
		case errors.Is(err, repository.ErrRoleHasAssignments):
			httpx.WriteProblem(w, http.StatusConflict, "Role In Use", "Cannot delete a role with active user assignments.")
		default:
			httpx.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "An unexpected error occurred.")
		}
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *RoleHandler) AssignPlatformRole(w http.ResponseWriter, r *http.Request) {
	principal, ok := identity.PrincipalFromContext(r.Context())
	if !ok || principal == nil || !principal.IsValid() {
		httpx.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "Authentication is required.")
		return
	}

	targetUserID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "Invalid Request", "User ID must be a valid UUID.")
		return
	}

	var req assignPlatformRoleRequest
	if err := decodeJSON(w, r, &req); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "Invalid Request", "Request body must contain valid JSON.")
		return
	}

	roleID, err := uuid.Parse(strings.TrimSpace(req.RoleID))
	if err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "Invalid Request", "role_id must be a valid UUID.")
		return
	}

	err = h.roleAssignService.AssignPlatformRole(r.Context(), principal.UserID, targetUserID, roleID)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrCannotModifyOwnPlatformRole):
			httpx.WriteProblem(w, http.StatusForbidden, "Forbidden", "You cannot modify your own platform role.")
		case errors.Is(err, service.ErrCannotRemoveLastPlatformAdmin):
			httpx.WriteProblem(w, http.StatusConflict, "Last Platform Admin", "Cannot remove or demote the last active platform administrator.")
		case errors.Is(err, service.ErrRoleNotFound):
			httpx.WriteProblem(w, http.StatusBadRequest, "Invalid Role", "The specified role does not exist.")
		case errors.Is(err, service.ErrInvalidPlatformRole):
			httpx.WriteProblem(w, http.StatusBadRequest, "Invalid Role", "The specified role is not a platform role.")
		case errors.Is(err, repository.ErrNotFound):
			httpx.WriteProblem(w, http.StatusNotFound, "User Not Found", "The target user was not found.")
		case errors.Is(err, service.ErrInactiveUser):
			httpx.WriteProblem(w, http.StatusBadRequest, "Inactive User", "The target user is inactive.")
		case errors.Is(err, service.ErrForbidden):
			httpx.WriteProblem(w, http.StatusForbidden, "Forbidden", "You do not have permission to assign platform roles.")
		default:
			httpx.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "An unexpected error occurred.")
		}
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *RoleHandler) RemovePlatformRole(w http.ResponseWriter, r *http.Request) {
	principal, ok := identity.PrincipalFromContext(r.Context())
	if !ok || principal == nil || !principal.IsValid() {
		httpx.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "Authentication is required.")
		return
	}

	targetUserID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "Invalid Request", "User ID must be a valid UUID.")
		return
	}

	err = h.roleAssignService.RemovePlatformRole(r.Context(), principal.UserID, targetUserID)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrCannotModifyOwnPlatformRole):
			httpx.WriteProblem(w, http.StatusForbidden, "Forbidden", "You cannot remove your own platform role.")
		case errors.Is(err, service.ErrCannotRemoveLastPlatformAdmin):
			httpx.WriteProblem(w, http.StatusConflict, "Last Platform Admin", "Cannot remove or demote the last active platform administrator.")
		case errors.Is(err, repository.ErrNotFound):
			httpx.WriteProblem(w, http.StatusNotFound, "Assignment Not Found", "The user does not have an active platform role assignment.")
		case errors.Is(err, service.ErrForbidden):
			httpx.WriteProblem(w, http.StatusForbidden, "Forbidden", "You do not have permission to manage platform roles.")
		default:
			httpx.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "An unexpected error occurred.")
		}
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *RoleHandler) GetPlatformRole(w http.ResponseWriter, r *http.Request) {
	targetUserID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "Invalid Request", "User ID must be a valid UUID.")
		return
	}

	role, err := h.roleAssignService.GetPlatformRole(r.Context(), targetUserID)
	if err != nil {
		if errors.Is(err, service.ErrRoleNotFound) || errors.Is(err, repository.ErrNotFound) {
			httpx.WriteProblem(w, http.StatusNotFound, "Role Not Found", "No platform role assigned to this user.")
			return
		}
		httpx.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "An unexpected error occurred.")
		return
	}

	writeJSON(w, http.StatusOK, formatRole(role))
}

func (h *RoleHandler) ListUsersByRole(w http.ResponseWriter, r *http.Request) {
	tenantID, err := uuid.Parse(r.PathValue("tenantID"))
	if err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "Invalid Request", "Tenant ID must be a valid UUID.")
		return
	}
	roleID, err := uuid.Parse(r.PathValue("roleID"))
	if err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "Invalid Request", "Role ID must be a valid UUID.")
		return
	}

	records, err := h.roleAssignService.ListUsersByRole(r.Context(), tenantID, roleID)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "An unexpected error occurred.")
		return
	}

	items := make([]tenantMemberResponse, len(records))
	for i := range records {
		items[i] = formatMember(&records[i])
	}

	writeJSON(w, http.StatusOK, struct {
		Users []tenantMemberResponse `json:"users"`
	}{Users: items})
}
