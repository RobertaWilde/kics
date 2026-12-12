package drift

import (
	"context"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// memorySource is a controllable Source used to inject bundle changes without
// touching the filesystem.
type memorySource struct {
	mu          sync.RWMutex
	environment string
	bundle      *Bundle
	version     int
	loadCount   int64
	changedAt   time.Time
}

func newMemorySource(environment string, bundle *Bundle, now time.Time) *memorySource {
	return &memorySource{environment: environment, bundle: bundle, changedAt: now}
}

func (s *memorySource) Environment() string { return s.environment }

func (s *memorySource) Load(_ context.Context) (*Bundle, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	atomic.AddInt64(&s.loadCount, 1)
	return deepCopyBundle(s.bundle), nil
}

func (s *memorySource) Manifest(_ context.Context) ([]FileEntry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return []FileEntry{{
		Path:    s.environment + ".json",
		Size:    int64(s.version),
		ModTime: time.Unix(int64(s.version), 0),
	}}, nil
}

func (s *memorySource) mutate(now time.Time, mutate func(*Bundle)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	mutate(s.bundle)
	s.version++
	s.changedAt = now
}

func (s *memorySource) ContentChangedAt() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.changedAt
}

func deepCopyBundle(source *Bundle) *Bundle {
	policies := make([]Policy, len(source.Policies))
	for index, policy := range source.Policies {
		policies[index] = Policy{
			ID:       policy.ID,
			Name:     policy.Name,
			Enforced: policy.Enforced,
			Rules:    cloneMap(policy.Rules),
			Metadata: cloneMap(policy.Metadata),
		}
	}
	exemptions := make([]Exemption, len(source.Exemptions))
	for index, exemption := range source.Exemptions {
		environments := make([]string, len(exemption.Environments))
		copy(environments, exemption.Environments)
		exemptions[index] = exemption
		exemptions[index].Environments = environments
		if exemption.ExpiresAt != nil {
			expiry := *exemption.ExpiresAt
			exemptions[index].ExpiresAt = &expiry
		}
	}
	ignoreKeys := make([]string, len(source.IgnoreKeys))
	copy(ignoreKeys, source.IgnoreKeys)
	return &Bundle{
		Environment: source.Environment,
		Revision:    source.Revision,
		GeneratedAt: source.GeneratedAt,
		Policies:    policies,
		Exemptions:  exemptions,
		IgnoreKeys:  ignoreKeys,
	}
}

func cloneMap(source map[string]any) map[string]any {
	if source == nil {
		return nil
	}
	target := make(map[string]any, len(source))
	for key, value := range source {
		target[key] = value
	}
	return target
}

func (s *memorySource) loads() int {
	return int(atomic.LoadInt64(&s.loadCount))
}

func newTestMonitor(t *testing.T, clock Clock, baseline, target *memorySource,
	interval time.Duration) (*Monitor, *Ledger) {
	t.Helper()
	store, err := NewFileStore(filepath.Join(t.TempDir(), "snapshots"), 8)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	ledger, err := OpenLedger(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}
	monitor := NewMonitor(MonitorConfig{
		Interval: interval,
		Debounce: 10 * time.Millisecond,
		Baseline: baseline,
		Targets:  []Source{target},
		Budget:   NewBudget(time.Millisecond),
	}, NewDetector(testConfig()), store, ledger).WithClock(clock)
	return monitor, ledger
}

func TestMonitorDetectsDriftWithinLatencySLO(t *testing.T) {
	start := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	clock := NewVirtualClock(start)

	baseline := newMemorySource("prod", baselineBundle(), start)
	target := newMemorySource("test", baselineBundle(), start)
	target.bundle.Environment = "test"

	interval := time.Minute
	monitor, _ := newTestMonitor(t, clock, baseline, target, interval)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = monitor.Run(ctx) }()

	// Let the debounce timer initialize with a no-op event.
	clock.Advance(20 * time.Millisecond)

	// Inject the headline drift: test exemption scope expanded into prod-like
	// restriction breach and policy enforcement disabled.
	changeAt := clock.Now()
	target.mutate(changeAt, func(bundle *Bundle) {
		bundle.Policies[0].Enforced = false
		bundle.Exemptions[0].Environments = []string{"test", "prod"}
	})
	monitor.Notify(ChangeEvent{Environment: "test", OccurredAt: changeAt})

	// Advance past the debounce window so the event-driven scan fires.
	clock.Advance(20 * time.Millisecond)

	var report *Report
	select {
	case report = <-monitor.Reports():
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for drift report")
	}
	if len(report.Findings) == 0 {
		t.Fatal("expected drift findings after exemption scope expansion")
	}

	maximum, ok := monitor.LatencySLO()
	if !ok {
		t.Fatalf("latency SLO violated: %s > %s", maximum, MaxDetectionLatency)
	}
	if maximum > interval {
		t.Fatalf("event-driven latency %s should be well under interval %s", maximum, interval)
	}
}

func TestMonitorSafetyNetDetectsLostEvents(t *testing.T) {
	start := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	clock := NewVirtualClock(start)

	baseline := newMemorySource("prod", baselineBundle(), start)
	target := newMemorySource("test", baselineBundle(), start)
	target.bundle.Environment = "test"

	interval := time.Minute
	monitor, ledger := newTestMonitor(t, clock, baseline, target, interval)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = monitor.Run(ctx) }()

	// First periodic scan establishes a clean snapshot.
	clock.Advance(interval + time.Millisecond)
	waitForReport(t, monitor)

	// A change happens but its event is deliberately never delivered.
	target.mutate(clock.Now(), func(bundle *Bundle) {
		bundle.Policies[0].Enforced = false
	})

	// The safety-net ticker must still surface the drift within one interval.
	clock.Advance(interval)
	report := waitForReport(t, monitor)
	if len(report.Findings) == 0 {
		t.Fatal("safety-net scan must detect drift even when the event was lost")
	}

	entries, err := ledger.Entries()
	if err != nil {
		t.Fatalf("ledger entries: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("detected drift must be recorded in the audit ledger")
	}
}

func TestMonitorIncrementalScanSkipsUnchangedBundle(t *testing.T) {
	start := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	clock := NewVirtualClock(start)

	baseline := newMemorySource("prod", baselineBundle(), start)
	target := newMemorySource("test", baselineBundle(), start)
	target.bundle.Environment = "test"

	monitor, _ := newTestMonitor(t, clock, baseline, target, time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = monitor.Run(ctx) }()

	clock.Advance(time.Minute + time.Millisecond)
	first := waitForReport(t, monitor)

	clock.Advance(time.Minute)
	second := waitForReport(t, monitor)

	if !second.Stats.Incremental {
		t.Fatal("unchanged bundle must be flagged as an incremental scan")
	}
	if second.Stats.OverheadRatio > DefaultOverheadLimit {
		t.Fatalf("incremental overhead %.2f exceeds %.1f", second.Stats.OverheadRatio, DefaultOverheadLimit)
	}
	if first.Stats.Incremental {
		t.Fatal("first scan with no prior snapshot cannot be incremental")
	}
}

func TestWatchdogRescuesStaleEnvironment(t *testing.T) {
	start := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	clock := NewVirtualClock(start)

	baseline := newMemorySource("prod", baselineBundle(), start)
	target := newMemorySource("test", baselineBundle(), start)
	target.bundle.Environment = "test"

	monitor, _ := newTestMonitor(t, clock, baseline, target, time.Minute)
	watchdog := NewWatchdog(monitor, clock)

	if stale := watchdog.StaleEnvironments(); len(stale) != 1 || stale[0] != "test" {
		t.Fatalf("unscanned environment should be stale, got %v", stale)
	}

	rescued, err := watchdog.ForceRescan(context.Background())
	if err != nil {
		t.Fatalf("force rescan: %v", err)
	}
	if rescued != 1 {
		t.Fatalf("expected one rescued environment, got %d", rescued)
	}
	if stale := watchdog.StaleEnvironments(); len(stale) != 0 {
		t.Fatalf("rescued environment must no longer be stale, got %v", stale)
	}
}

func waitForReport(t *testing.T, monitor *Monitor) *Report {
	t.Helper()
	select {
	case report := <-monitor.Reports():
		return report
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for report")
		return nil
	}
}
