package authorization

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nooman57554/The_Orb/orb_libs/identity"
)

// mockSnapshotSource implements SnapshotSource with controllable version and failure simulation.
type mockSnapshotSource struct {
	mu           sync.Mutex
	version      int64
	loadCount    int64
	snapshotFunc func(v int64) *PolicySnapshot
	failVersion  bool
	failSnapshot bool
}

func (m *mockSnapshotSource) GetLatestVersion(ctx context.Context) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.failVersion {
		return 0, errors.New("database connection timeout")
	}
	return m.version, nil
}

func (m *mockSnapshotSource) LoadSnapshot(ctx context.Context) (*PolicySnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.loadCount++
	if m.failSnapshot {
		return nil, errors.New("database query error")
	}
	if m.snapshotFunc != nil {
		return m.snapshotFunc(m.version), nil
	}
	return makeTestSnapshot(m.version, time.Now()), nil
}

func (m *mockSnapshotSource) getLoadCount() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.loadCount
}

func (m *mockSnapshotSource) setVersion(v int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.version = v
}

func (m *mockSnapshotSource) setFailVersion(fail bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failVersion = fail
}

func (m *mockSnapshotSource) setFailSnapshot(fail bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failSnapshot = fail
}

func TestRuntime_SyncAndConfigValidation(t *testing.T) {
	ctx := context.Background()

	// 1. Nil source fails
	if _, err := NewRuntime(nil); !errors.Is(err, ErrNilSnapshotSource) {
		t.Fatalf("expected ErrNilSnapshotSource, got %v", err)
	}

	// 2. Invalid RuntimeConfig values must be rejected (not silently overwritten)
	source := &mockSnapshotSource{version: 1}
	if _, err := NewRuntime(source, RuntimeConfig{
		PollInterval: 5 * time.Second,
		RetryBackoff: 1 * time.Second,
		MaxPolicyAge: 0,
	}); !errors.Is(err, ErrInvalidRuntimeConfig) {
		t.Fatalf("expected ErrInvalidRuntimeConfig for zero MaxPolicyAge, got %v", err)
	}

	// 3. Successful initial sync
	rt, err := NewRuntime(source)
	if err != nil {
		t.Fatalf("create runtime: %v", err)
	}

	if err := rt.SyncOnce(ctx); err != nil {
		t.Fatalf("sync runtime: %v", err)
	}

	if !rt.Holder().IsReady() {
		t.Fatalf("expected holder ready after sync")
	}
	if rt.Holder().Version() != 1 {
		t.Fatalf("expected version 1, got %d", rt.Holder().Version())
	}

	// 4. Failed sync fails closed
	failingSource := &mockSnapshotSource{failSnapshot: true}
	failingRt, err := NewRuntime(failingSource)
	if err != nil {
		t.Fatalf("create failing runtime: %v", err)
	}

	if err := failingRt.SyncOnce(ctx); err == nil {
		t.Fatalf("expected sync error on failing source")
	}
	if failingRt.Holder().IsReady() {
		t.Fatalf("expected failing holder NOT ready")
	}
	if failingRt.Holder().LastRefreshError() == nil {
		t.Fatalf("expected refresh error recorded")
	}
}

func TestRuntime_StartPerformsInitialSync(t *testing.T) {
	ctx := context.Background()
	source := &mockSnapshotSource{version: 1}

	rt, err := NewRuntime(source)
	if err != nil {
		t.Fatalf("create runtime: %v", err)
	}

	// Start must immediately sync and become ready
	if err := rt.Start(ctx); err != nil {
		t.Fatalf("start runtime: %v", err)
	}
	defer rt.Stop()

	if !rt.Holder().IsReady() {
		t.Fatalf("expected holder ready immediately after Start")
	}
	if rt.Holder().Version() != 1 {
		t.Fatalf("expected version 1, got %d", rt.Holder().Version())
	}
	if rt.Authorizer() == nil {
		t.Fatalf("expected non-nil authorizer on runtime")
	}
}

func TestRuntime_StartTransientFailure_FailClosedAndRecover(t *testing.T) {
	ctx := context.Background()
	// Initially failing snapshot source
	source := &mockSnapshotSource{
		version:      1,
		failSnapshot: true,
	}

	rt, err := NewRuntime(source, RuntimeConfig{
		PollInterval: 50 * time.Millisecond,
		RetryBackoff: 10 * time.Millisecond,
		MaxPolicyAge: 10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("create runtime: %v", err)
	}

	// Start should succeed even if initial snapshot fails transiently
	if err := rt.Start(ctx); err != nil {
		t.Fatalf("start runtime with transient failure should succeed, got: %v", err)
	}
	defer rt.Stop()

	// Must fail closed (not ready) initially
	if rt.Holder().IsReady() {
		t.Fatalf("expected holder NOT ready during initial failure")
	}

	// Authorization requests must be denied while policy is unavailable
	adminPrincipal := &identity.Principal{
		UserID:    uuid.MustParse("01a00000-0000-7000-8000-000000000010"),
		SessionID: uuid.New(),
		TokenID:   uuid.New(),
	}
	d, err := rt.Engine().Authorize(ctx, AuthorizationRequest{
		Principal:  adminPrincipal,
		Permission: PermPlatformTenantList,
	})
	if err == nil || d.Allowed || d.Reason != ReasonPolicyUnavailable {
		t.Fatalf("expected fail-closed with ReasonPolicyUnavailable, got: %+v, err: %v", d, err)
	}

	// Database recovers: background retry should install snapshot and become ready
	source.setFailSnapshot(false)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if rt.Holder().IsReady() && rt.Holder().Version() == 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	if !rt.Holder().IsReady() {
		t.Fatalf("runtime failed to recover in background after source restored")
	}

	// Now authorization must succeed
	d, err = rt.Engine().Authorize(ctx, AuthorizationRequest{
		Principal:  adminPrincipal,
		Permission: PermPlatformTenantList,
	})
	if err != nil || !d.Allowed {
		t.Fatalf("expected allowed after recovery, got: %+v, err: %v", d, err)
	}
}

func TestRuntime_MultiInstanceDistribution(t *testing.T) {
	ctx := context.Background()

	// Shared source representing the central database
	source := &mockSnapshotSource{version: 1}

	// Instance 1
	rt1, err := NewRuntime(source, RuntimeConfig{
		PollInterval: 50 * time.Millisecond,
		RetryBackoff: 10 * time.Millisecond,
		MaxPolicyAge: 10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("create rt1: %v", err)
	}

	// Instance 2
	rt2, err := NewRuntime(source, RuntimeConfig{
		PollInterval: 50 * time.Millisecond,
		RetryBackoff: 10 * time.Millisecond,
		MaxPolicyAge: 10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("create rt2: %v", err)
	}

	// Start both (Start automatically performs initial sync)
	if err := rt1.Start(ctx); err != nil {
		t.Fatalf("start rt1: %v", err)
	}
	defer rt1.Stop()

	if err := rt2.Start(ctx); err != nil {
		t.Fatalf("start rt2: %v", err)
	}
	defer rt2.Stop()

	// Update central version to 2
	source.setVersion(2)

	// Both instances must independently observe version 2
	checkCondition := func(rt *Runtime, targetVer int64, timeout time.Duration) bool {
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			if rt.Holder().Version() >= targetVer {
				return true
			}
			time.Sleep(10 * time.Millisecond)
		}
		return false
	}

	if !checkCondition(rt1, 2, 2*time.Second) {
		t.Fatalf("instance 1 failed to update to version 2 within timeout; version is %d", rt1.Holder().Version())
	}
	if !checkCondition(rt2, 2, 2*time.Second) {
		t.Fatalf("instance 2 failed to update to version 2 within timeout; version is %d", rt2.Holder().Version())
	}
}

func TestRuntime_StalenessPolicyWithConfirmation(t *testing.T) {
	ctx := context.Background()

	// Snapshot was created 10 minutes ago, but confirmation succeeds
	createdAt := time.Now().Add(-10 * time.Minute)
	source := &mockSnapshotSource{
		version: 1,
		snapshotFunc: func(v int64) *PolicySnapshot {
			return makeTestSnapshot(v, createdAt)
		},
	}

	rt, err := NewRuntime(source, RuntimeConfig{
		PollInterval: 50 * time.Millisecond,
		RetryBackoff: 10 * time.Millisecond,
		MaxPolicyAge: 1 * time.Minute,
	})
	if err != nil {
		t.Fatalf("create runtime: %v", err)
	}

	if err := rt.SyncOnce(ctx); err != nil {
		t.Fatalf("sync: %v", err)
	}

	// Because SyncOnce recorded refresh success just now, the engine must NOT be stale,
	// even though the snapshot CreatedAt is 10 minutes old!
	if !rt.Engine().IsReady() {
		t.Fatalf("expected engine to be ready because policy version was successfully confirmed")
	}

	adminPrincipal := &identity.Principal{
		UserID:    uuid.MustParse("01a00000-0000-7000-8000-000000000010"),
		SessionID: uuid.New(),
		TokenID:   uuid.New(),
	}

	d, err := rt.Engine().Authorize(ctx, AuthorizationRequest{
		Principal:  adminPrincipal,
		Permission: PermPlatformTenantList,
	})
	if err != nil || !d.Allowed {
		t.Fatalf("expected allowed, got decision: %+v, err: %v", d, err)
	}

	// Now simulate that the database is down for longer than MaxPolicyAge
	// Set last successful refresh to 2 minutes ago
	rt.Holder().RecordRefreshFailure(errors.New("db down"), time.Now())
	// Artificially age the last successful refresh
	rt.Holder().mu.Lock()
	rt.Holder().lastSuccessfulRefresh = time.Now().Add(-2 * time.Minute)
	rt.Holder().mu.Unlock()

	// Now the runtime must fail closed with ErrPolicyStale
	d, err = rt.Engine().Authorize(ctx, AuthorizationRequest{
		Principal:  adminPrincipal,
		Permission: PermPlatformTenantList,
	})
	if !errors.Is(err, ErrPolicyStale) || d.Allowed || d.Reason != ReasonPolicyStale {
		t.Fatalf("expected fail-closed with ErrPolicyStale, got decision: %+v, err: %v", d, err)
	}
}

func TestRuntime_LifecycleAndRaceRegression(t *testing.T) {
	ctx := context.Background()
	source := &mockSnapshotSource{version: 1}

	rt, err := NewRuntime(source, RuntimeConfig{
		PollInterval: 20 * time.Millisecond,
		RetryBackoff: 5 * time.Millisecond,
		MaxPolicyAge: 10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("create runtime: %v", err)
	}

	// Start
	if err := rt.Start(ctx); err != nil {
		t.Fatalf("start: %v", err)
	}

	// Starting again must return ErrRuntimeAlreadyStarted
	if err := rt.Start(ctx); !errors.Is(err, ErrRuntimeAlreadyStarted) {
		t.Fatalf("expected ErrRuntimeAlreadyStarted, got %v", err)
	}

	// Let it run for several polling cycles
	time.Sleep(60 * time.Millisecond)

	// Stop cleanly
	rt.Stop()

	// Stopping again is idempotent
	rt.Stop()

	// Starting after stop must return ErrRuntimeStopped (one-shot lifecycle)
	if err := rt.Start(ctx); !errors.Is(err, ErrRuntimeStopped) {
		t.Fatalf("expected ErrRuntimeStopped, got %v", err)
	}
}

func TestRuntime_TransientFailureAndRetry(t *testing.T) {
	ctx := context.Background()
	source := &mockSnapshotSource{version: 1}

	rt, err := NewRuntime(source, RuntimeConfig{
		PollInterval: 30 * time.Millisecond,
		RetryBackoff: 10 * time.Millisecond,
		MaxPolicyAge: 10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("create runtime: %v", err)
	}

	if err := rt.Start(ctx); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer rt.Stop()

	// Simulate transient version query failure
	source.setFailVersion(true)
	time.Sleep(50 * time.Millisecond)

	// Verify error was recorded on holder
	if rt.Holder().LastRefreshError() == nil {
		t.Fatalf("expected last refresh error recorded during transient failure")
	}

	// Recover DB and bump version
	source.setFailVersion(false)
	source.setVersion(2)

	// Wait for retry recovery
	deadline := time.Now().Add(2 * time.Second)
	updated := false
	for time.Now().Before(deadline) {
		if rt.Holder().Version() == 2 && rt.Holder().LastRefreshError() == nil {
			updated = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	if !updated {
		t.Fatalf("runtime failed to recover from transient error and reach version 2")
	}
}

func TestRuntime_ConcurrentSyncSerialization(t *testing.T) {
	ctx := context.Background()
	source := &mockSnapshotSource{version: 1}

	rt, err := NewRuntime(source)
	if err != nil {
		t.Fatalf("create runtime: %v", err)
	}
	if err := rt.SyncOnce(ctx); err != nil {
		t.Fatalf("initial sync: %v", err)
	}

	var activeCalls int64
	var maxConcurrent int64

	source.snapshotFunc = func(v int64) *PolicySnapshot {
		cur := atomic.AddInt64(&activeCalls, 1)
		for {
			oldMax := atomic.LoadInt64(&maxConcurrent)
			if cur <= oldMax || atomic.CompareAndSwapInt64(&maxConcurrent, oldMax, cur) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		atomic.AddInt64(&activeCalls, -1)
		return makeTestSnapshot(v, time.Now())
	}

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(v int64) {
			defer wg.Done()
			source.setVersion(v)
			_ = rt.SyncOnce(ctx)
		}(int64(i + 2))
	}
	wg.Wait()

	if atomic.LoadInt64(&maxConcurrent) > 1 {
		t.Errorf("expected max concurrent snapshot loads to be 1, got %d", maxConcurrent)
	}
}

func TestRuntime_VersionRegression_ReloadsLowerVersionSnapshot(t *testing.T) {
	ctx := context.Background()

	// Start with DB at version 10 where userPlatformAdmin is active and allowed.
	source := &mockSnapshotSource{version: 10}
	rt, err := NewRuntime(source)
	if err != nil {
		t.Fatalf("create runtime: %v", err)
	}

	if err := rt.SyncOnce(ctx); err != nil {
		t.Fatalf("initial sync failed: %v", err)
	}
	if rt.Holder().Version() != 10 {
		t.Fatalf("expected installed version 10, got %d", rt.Holder().Version())
	}

	// Simulate DB restore/rollback to version 5 where tenantMemberA is inactive in v5.
	source.setVersion(5)
	source.snapshotFunc = func(v int64) *PolicySnapshot {
		snap, err := NewPolicySnapshot(SnapshotData{
			Version:   v,
			CreatedAt: time.Now().UTC(),
			Users: map[string]UserPolicy{
				"01a00000-0000-7000-8000-000000000010": {Active: true},
				"01a00000-0000-7000-8000-000000000030": {Active: false},
			},
			Tenants: map[string]TenantPolicy{
				"01a00000-0000-7000-8000-000000000001": {Active: true},
			},
			PlatformAssignments: map[string]string{
				"01a00000-0000-7000-8000-000000000010": "01a00000-0000-7000-8000-000000000100",
			},
			TenantAssignments: map[string]map[string]string{},
			Roles: map[string]RolePolicy{
				"01a00000-0000-7000-8000-000000000100": {
					ID:          "01a00000-0000-7000-8000-000000000100",
					Name:        "PLATFORM_ADMIN",
					Scope:       RoleScopePlatform,
					Permissions: []string{PermPlatformTenantList},
				},
			},
			Permissions: map[string]PermissionDefinition{
				PermPlatformTenantList: {Name: PermPlatformTenantList, Scope: ScopePlatform},
			},
		})
		if err != nil {
			t.Fatalf("build v5 snapshot: %v", err)
		}
		return snap
	}

	if err := rt.SyncOnce(ctx); err != nil {
		t.Fatalf("expected version regression sync to succeed, got: %v", err)
	}

	if rt.Holder().Version() != 5 {
		t.Fatalf("expected installed version 5 after regression reload, got %d", rt.Holder().Version())
	}
	if !rt.Holder().IsReady() {
		t.Fatalf("expected holder to remain ready after installing valid v5 snapshot")
	}
	if source.getLoadCount() != 2 {
		t.Fatalf("expected 2 snapshot loads (v10 + v5), got %d", source.getLoadCount())
	}

	// Engine must now evaluate against the installed v5 snapshot.
	memberPrincipal := &identity.Principal{
		UserID:    uuid.MustParse("01a00000-0000-7000-8000-000000000030"),
		SessionID: uuid.New(),
		TokenID:   uuid.New(),
	}
	d, err := rt.Engine().Authorize(ctx, AuthorizationRequest{
		Principal:  memberPrincipal,
		Permission: PermTenantRead,
		TenantID:   "01a00000-0000-7000-8000-000000000001",
	})
	if err != nil || d.Allowed || d.Reason != ReasonUserInactive || d.PolicyVersion != 5 {
		t.Fatalf("expected decision against v5 policy with ReasonUserInactive, got %+v (err=%v)", d, err)
	}
}

func TestRuntime_FailedReloadPreservesLastKnownGoodSnapshot(t *testing.T) {
	ctx := context.Background()
	source := &mockSnapshotSource{version: 10}

	rt, err := NewRuntime(source)
	if err != nil {
		t.Fatalf("create runtime: %v", err)
	}
	if err := rt.SyncOnce(ctx); err != nil {
		t.Fatalf("initial sync failed: %v", err)
	}

	goodSnap, err := rt.Holder().Get()
	if err != nil {
		t.Fatalf("get installed snapshot: %v", err)
	}
	confirmedBefore := rt.Holder().LastSuccessfulRefresh()

	// Case 1: DB version changes to 5, but LoadSnapshot fails with source error
	source.setVersion(5)
	source.setFailSnapshot(true)

	time.Sleep(5 * time.Millisecond)
	if err := rt.SyncOnce(ctx); err == nil {
		t.Fatalf("expected sync error when LoadSnapshot fails")
	}

	preservedSnap, err := rt.Holder().Get()
	if err != nil || preservedSnap != goodSnap || preservedSnap.Version() != 10 {
		t.Fatalf("expected previously installed v10 snapshot to be preserved untouched")
	}
	if !rt.Holder().LastSuccessfulRefresh().Equal(confirmedBefore) {
		t.Fatalf("failed reload must not advance LastSuccessfulRefresh")
	}
	if rt.Holder().LastRefreshError() == nil {
		t.Fatalf("expected refresh error recorded")
	}

	// Case 2: LoadSnapshot returns an invalid snapshot (fails structural validation in Set)
	source.setFailSnapshot(false)
	source.setVersion(11)
	source.snapshotFunc = func(v int64) *PolicySnapshot {
		return &PolicySnapshot{version: v, createdAt: time.Now().UTC()} // missing catalog maps
	}

	if err := rt.SyncOnce(ctx); err == nil {
		t.Fatalf("expected sync error when returned snapshot is structurally invalid")
	}

	preservedSnap, err = rt.Holder().Get()
	if err != nil || preservedSnap != goodSnap || preservedSnap.Version() != 10 {
		t.Fatalf("expected v10 snapshot preserved after invalid snapshot rejection")
	}
	if !rt.Holder().IsReady() {
		t.Fatalf("expected holder to remain ready with preserved valid v10 snapshot")
	}
}

func TestRuntime_UnchangedVersion_ConfirmsWithoutReloading(t *testing.T) {
	ctx := context.Background()
	source := &mockSnapshotSource{version: 10}

	rt, err := NewRuntime(source)
	if err != nil {
		t.Fatalf("create runtime: %v", err)
	}

	if err := rt.SyncOnce(ctx); err != nil {
		t.Fatalf("initial sync failed: %v", err)
	}
	if source.getLoadCount() != 1 {
		t.Fatalf("expected 1 snapshot load on initial sync, got %d", source.getLoadCount())
	}

	snapBefore, err := rt.Holder().Get()
	if err != nil {
		t.Fatalf("get snapshot before: %v", err)
	}
	confirmedBefore := rt.Holder().LastSuccessfulRefresh()

	time.Sleep(10 * time.Millisecond)

	// Unchanged DB version (10 == 10) must confirm freshness without reloading snapshot
	if err := rt.SyncOnce(ctx); err != nil {
		t.Fatalf("unchanged version sync failed: %v", err)
	}

	if source.getLoadCount() != 1 {
		t.Fatalf("expected LoadSnapshot NOT to be called when version unchanged, loadCount=%d", source.getLoadCount())
	}
	snapAfter, err := rt.Holder().Get()
	if err != nil {
		t.Fatalf("get snapshot after: %v", err)
	}
	if snapAfter != snapBefore {
		t.Fatalf("expected snapshot pointer to remain unchanged without unnecessary replacement")
	}
	if !rt.Holder().LastSuccessfulRefresh().After(confirmedBefore) {
		t.Fatalf("expected LastSuccessfulRefresh to advance on unchanged version confirmation")
	}
}
