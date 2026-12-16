package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/nooman57554/The_Orb/orb_libs/authorization"
	"github.com/nooman57554/The_Orb/orb_libs/authorization/postgres"
	"github.com/nooman57554/The_Orb/orb_libs/dbconnector"
	"github.com/nooman57554/The_Orb/orb_libs/identity/httpauth"
	"github.com/nooman57554/The_Orb/orb_libs/identity/jwtverify"
	"github.com/nooman57554/The_Orb/services/iam/auth"
	"github.com/nooman57554/The_Orb/services/iam/config"
	"github.com/nooman57554/The_Orb/services/iam/handler"
	"github.com/nooman57554/The_Orb/services/iam/keyloader"
	"github.com/nooman57554/The_Orb/services/iam/repository"
	"github.com/nooman57554/The_Orb/services/iam/service"
)

func run() error {
	ctx, cancel := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer cancel()

	// 1. Load IAM configuration
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load IAM configuration: %w", err)
	}

	// 2. Initialize database connection pool
	db, err := dbconnector.New(ctx, cfg.DatabaseConfig())
	if err != nil {
		return fmt.Errorf("create database connector: %w", err)
	}
	defer db.Close()

	// 3. Initialize simplified shared authorization runtime
	authzRuntime, err := postgres.NewRuntime(
		db.Pool(),
		authorization.DefaultRuntimeConfig(),
	)
	if err != nil {
		return fmt.Errorf("initialize authorization runtime: %w", err)
	}

	if err := authzRuntime.Start(ctx); err != nil {
		return fmt.Errorf("start authorization runtime: %w", err)
	}
	defer authzRuntime.Stop()

	authorizer := authzRuntime.Authorizer()

	// 4. Initialize JWT manager and verifier
	jwtManager, tokenVerifier, err := initAuth(cfg)
	if err != nil {
		return fmt.Errorf("initialize JWT auth: %w", err)
	}

	// 5. Construct repositories
	outboxRepo := repository.NewPostgresOutboxRepository(db)
	userRepo := repository.NewPostgresUserRepository(db, outboxRepo)
	sessionRepo := repository.NewPostgresSessionRepository(db)
	tenantRepo := repository.NewPostgresTenantRepository(db, outboxRepo)
	roleRepo := repository.NewPostgresRoleRepository(db, outboxRepo)
	permRepo := repository.NewPostgresPermissionRepository(db)
	roleAssignRepo := repository.NewPostgresRoleAssignmentRepository(db, outboxRepo)

	// 6. Construct core domain services
	roleAssignService, err := service.NewRoleAssignmentService(
		roleAssignRepo,
		roleRepo,
		userRepo,
		tenantRepo,
	)
	if err != nil {
		return fmt.Errorf("initialize role assignment service: %w", err)
	}

	roleService, err := service.NewRoleService(
		roleRepo,
		permRepo,
	)
	if err != nil {
		return fmt.Errorf("initialize role service: %w", err)
	}

	tenantService, err := service.NewTenantService(tenantRepo)
	if err != nil {
		return fmt.Errorf("initialize tenant service: %w", err)
	}

	tenantUserService, err := service.NewTenantUserService(
		userRepo,
		tenantRepo,
		roleRepo,
		roleAssignService,
	)
	if err != nil {
		return fmt.Errorf("initialize tenant user service: %w", err)
	}

	userService := service.NewUserService(userRepo)
	authService, err := service.NewAuthService(
		userRepo,
		sessionRepo,
		jwtManager,
		cfg.JWTTTL,
		cfg.RefreshTokenTTL,
		cfg.RefreshReuseGracePeriod,
	)
	if err != nil {
		return fmt.Errorf("initialize auth service: %w", err)
	}

	// 7. Construct HTTP handlers
	authHandler := handler.NewAuthHandler(authService)
	permHandler := handler.NewPermissionHandler(roleService)
	roleHandler := handler.NewRoleHandler(roleService, roleAssignService)
	tenantHandler := handler.NewTenantHandler(tenantService)
	tenantUserHandler := handler.NewTenantUserHandler(tenantUserService, roleAssignService)
	userHandler := handler.NewUserHandler(userService)

	// 8. Construct bearer middleware with default-protected routing and explicit public exemptions
	bearerMiddleware, err := httpauth.NewBearerMiddleware(
		tokenVerifier,
		sessionRepo,
		"POST /v1/auth/login",
		"POST /v1/auth/refresh",
		"POST /v1/auth/logout",
	)
	if err != nil {
		return fmt.Errorf("initialize bearer middleware: %w", err)
	}

	// 9. Register HTTP routes
	mux := http.NewServeMux()

	// Auth routes (public)
	mux.HandleFunc("POST /v1/auth/login", authHandler.Login)
	mux.HandleFunc("POST /v1/auth/refresh", authHandler.Refresh)
	mux.HandleFunc("POST /v1/auth/logout", authHandler.Logout)

	// Permission Catalog routes
	mux.HandleFunc("GET /v1/permissions", authorizer.Require(authorization.PermTenantPermissionRead)(permHandler.ListPermissions))

	// Platform Role routes
	mux.HandleFunc("GET /v1/platform-roles", authorizer.Require(authorization.PermPlatformRoleRead)(roleHandler.ListPlatformRoles))
	mux.HandleFunc("PUT /v1/users/{id}/platform-role", authorizer.Require(authorization.PermPlatformRoleAssign)(roleHandler.AssignPlatformRole))
	mux.HandleFunc("DELETE /v1/users/{id}/platform-role", authorizer.Require(authorization.PermPlatformRoleAssign)(roleHandler.RemovePlatformRole))
	mux.HandleFunc("GET /v1/users/{id}/platform-role", authorizer.Require(authorization.PermPlatformRoleRead)(roleHandler.GetPlatformRole))

	// Tenant Role routes
	mux.HandleFunc("GET /v1/tenants/{tenantID}/roles", authorizer.Require(authorization.PermTenantRoleRead, authorization.RouteParam("tenantID"))(roleHandler.ListTenantRoles))
	mux.HandleFunc("POST /v1/tenants/{tenantID}/roles", authorizer.Require(authorization.PermTenantRoleCreate, authorization.RouteParam("tenantID"))(roleHandler.CreateCustomTenantRole))
	mux.HandleFunc("GET /v1/tenants/{tenantID}/roles/{roleID}", authorizer.Require(authorization.PermTenantRoleRead, authorization.RouteParam("tenantID"))(roleHandler.GetTenantRole))
	mux.HandleFunc("PATCH /v1/tenants/{tenantID}/roles/{roleID}", authorizer.Require(authorization.PermTenantRoleUpdate, authorization.RouteParam("tenantID"))(roleHandler.UpdateCustomTenantRole))
	mux.HandleFunc("DELETE /v1/tenants/{tenantID}/roles/{roleID}", authorizer.Require(authorization.PermTenantRoleDelete, authorization.RouteParam("tenantID"))(roleHandler.DeleteCustomTenantRole))
	mux.HandleFunc("GET /v1/tenants/{tenantID}/roles/{roleID}/users", authorizer.Require(authorization.PermTenantRoleRead, authorization.RouteParam("tenantID"))(roleHandler.ListUsersByRole))

	// Tenant Lifecycle routes
	mux.HandleFunc("POST /v1/tenants", authorizer.Require(authorization.PermPlatformTenantCreate)(tenantHandler.CreateTenant))
	mux.HandleFunc("GET /v1/tenants", authorizer.Require(authorization.PermPlatformTenantList)(tenantHandler.ListTenants))
	mux.HandleFunc("GET /v1/tenants/{id}", authorizer.Require(authorization.PermTenantRead, authorization.RouteParam("id"))(tenantHandler.GetTenant))
	mux.HandleFunc("PATCH /v1/tenants/{id}", authorizer.Require(authorization.PermTenantUpdate, authorization.RouteParam("id"))(tenantHandler.UpdateTenant))
	mux.HandleFunc("POST /v1/tenants/{id}/deactivate", authorizer.Require(authorization.PermPlatformTenantDeactivate)(tenantHandler.DeactivateTenant))
	mux.HandleFunc("POST /v1/tenants/{id}/reactivate", authorizer.Require(authorization.PermPlatformTenantReactivate)(tenantHandler.ReactivateTenant))

	// Tenant User / Membership routes
	mux.HandleFunc("POST /v1/tenants/{tenantID}/users", authorizer.Require(authorization.PermTenantUserCreate, authorization.RouteParam("tenantID"))(tenantUserHandler.ProvisionUser))
	mux.HandleFunc("GET /v1/tenants/{tenantID}/users", authorizer.Require(authorization.PermTenantUserRead, authorization.RouteParam("tenantID"))(tenantUserHandler.ListUsers))
	mux.HandleFunc("GET /v1/tenants/{tenantID}/users/{userID}", authorizer.Require(authorization.PermTenantUserRead, authorization.RouteParam("tenantID"))(tenantUserHandler.GetUser))
	mux.HandleFunc("POST /v1/tenants/{tenantID}/members", authorizer.Require(authorization.PermTenantUserAssignRole, authorization.RouteParam("tenantID"))(tenantUserHandler.AddMember))
	mux.HandleFunc("PATCH /v1/tenants/{tenantID}/users/{userID}/role", authorizer.Require(authorization.PermTenantUserAssignRole, authorization.RouteParam("tenantID"))(tenantUserHandler.ChangeRole))
	mux.HandleFunc("DELETE /v1/tenants/{tenantID}/users/{userID}", authorizer.Require(authorization.PermTenantUserRemove, authorization.RouteParam("tenantID"))(tenantUserHandler.RemoveMember))

	// User routes
	mux.HandleFunc("POST /v1/users", authorizer.Require(authorization.PermPlatformUserCreate)(userHandler.CreateUser))
	mux.HandleFunc("GET /v1/users/{id}", authorizer.Require(authorization.PermPlatformUserRead, authorization.ResourceRouteParam("user", "id"))(userHandler.GetUser))
	mux.HandleFunc("POST /v1/users/{id}/deactivate", authorizer.Require(authorization.PermPlatformUserDeactivate)(userHandler.DeactivateUser))
	mux.HandleFunc("POST /v1/users/{id}/reactivate", authorizer.Require(authorization.PermPlatformUserReactivate)(userHandler.ReactivateUser))

	server := &http.Server{
		Addr:         cfg.HTTPAddr,
		Handler:      bearerMiddleware.Require(mux),
		ReadTimeout:  cfg.HTTPReadTimeout,
		WriteTimeout: cfg.HTTPWriteTimeout,
		IdleTimeout:  cfg.HTTPIdleTimeout,
	}

	log.Printf("IAM server starting on %s", cfg.HTTPAddr)

	serverErr := make(chan error, 1)
	go func() {
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErr <- err
		}
	}()

	select {
	case err := <-serverErr:
		return fmt.Errorf("IAM HTTP server error: %w", err)
	case <-ctx.Done():
		log.Println("Received termination signal, shutting down IAM server...")
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()

	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Printf("Server graceful shutdown warning: %v", err)
	}
	log.Println("IAM server exited cleanly")
	return nil
}

func main() {
	if err := run(); err != nil {
		log.Printf("IAM service stopped with error: %v", err)
		os.Exit(1)
	}
}

func initAuth(cfg config.Config) (*auth.JWTManager, *jwtverify.Verifier, error) {
	keyLoader, err := keyloader.NewFileLoader(
		cfg.JWTPrivateKeyPath,
		cfg.JWTPublicKeysDir,
		cfg.JWTKeyID,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("configure JWT key loader: %w", err)
	}

	keySet, err := keyLoader.Load(context.Background())
	if err != nil {
		return nil, nil, fmt.Errorf("load JWT keys: %w", err)
	}

	jwtManager, err := auth.NewJWTManager(
		keySet.PrivateKey,
		keySet.ActiveKeyID,
		cfg.JWTIssuer,
		cfg.JWTAudience,
		cfg.JWTTTL,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("initialize JWT manager: %w", err)
	}

	tokenVerifier, err := jwtverify.NewVerifier(
		keySet.PublicKeys,
		cfg.JWTIssuer,
		cfg.JWTAudience,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("initialize token verifier: %w", err)
	}

	return jwtManager, tokenVerifier, nil
}
