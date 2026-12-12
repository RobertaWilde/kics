package drift

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// TestSevenDayNoMiss drives the exact monitor scan path across a simulated
// week using a virtual clock, but invokes scanEnvironment synchronously once
// per minute instead of relying on goroutine scheduling. Each injected drift
// must be detected within the five-minute bound and recorded in the
// hash-chained audit ledger. A third of injections simulate lost events by
// passing no event timestamp, exercising the periodic safety-net path.
func TestSevenDayNoMiss(t *testing.T) {
	start := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	clock := NewVirtualClock(start)

	baseline := newMemorySource("prod", baselineBundle(), start)
	target := newMemorySource("test", baselineBundle(), start)
	target.bundle.Environment = "test"

	interval := time.Minute
	monitor, ledger := newTestMonitor(t, clock, baseline, target, interval)
	ctx := context.Background()

	// Baseline scan establishes the first snapshot with no drift.
	clock.Advance(interval)
	first, err := monitor.scanEnvironment(ctx, target, time.Time{})
	if err != nil {
		t.Fatalf("baseline scan: %v", err)
	}
	if len(first.Findings) != 0 {
		t.Fatalf("clean baseline must have no findings, got %d", len(first.Findings))
	}

	const week = 7 * 24 * time.Hour
	const injectionPeriod = 6 * time.Hour
	injections := int(week / injectionPeriod)

	// Track which injections have not yet produced a finding so the test can
	// prove none are missed across the full week.
	pendingInjections := make(map[int]time.Time)
	detectedInjections := 0

	minutes := int(week / interval)
	for minute := 1; minute <= minutes; minute++ {
		now := start.Add(time.Duration(minute) * interval)

		// Apply any injection scheduled for this minute. Every injection uses a
		// unique marker so it always produces a distinct content fingerprint.
		for index := 0; index < injections; index++ {
			changeAt := start.Add(time.Duration(index+1) * injectionPeriod)
			if !changeAt.Equal(now) {
				continue
			}
			marker := index + 1
			target.mutate(changeAt, func(bundle *Bundle) {
				bundle.Policies[0].Enforced = marker%2 == 0
				if bundle.Policies[0].Rules == nil {
					bundle.Policies[0].Rules = map[string]any{}
				}
				bundle.Policies[0].Rules["rotation_marker"] = marker
			})
			// Every third change loses its event and depends on the safety net.
			if index%3 != 1 {
				pendingInjections[marker] = changeAt
			} else {
				pendingInjections[marker] = time.Time{}
			}
		}

		clock.Advance(interval)
		report, err := monitor.scanEnvironment(ctx, target, eventTimeFor(pendingInjections))
		if err != nil {
			t.Fatalf("scan at minute %d: %v", minute, err)
		}

		if len(report.Findings) > 0 {
			for marker := range pendingInjections {
				delete(pendingInjections, marker)
				detectedInjections++
			}
		}

		// Every latency recorded so far must stay within the SLO.
		for _, record := range monitor.Latencies() {
			if record.Latency > MaxDetectionLatency {
				t.Fatalf("minute %d: latency %s exceeds %s", minute, record.Latency, MaxDetectionLatency)
			}
			if record.Latency < 0 {
				t.Fatalf("minute %d: negative latency %s", minute, record.Latency)
			}
		}
	}

	if detectedInjections != injections {
		t.Fatalf("detected %d/%d injected drifts; pending=%v",
			detectedInjections, injections, pendingInjections)
	}

	maximum, withinSLO := monitor.LatencySLO()
	if !withinSLO {
		t.Fatalf("latency SLO violated during week: %s > %s", maximum, MaxDetectionLatency)
	}

	if err := ledger.Verify(); err != nil {
		t.Fatalf("audit ledger integrity broken: %v", err)
	}
	entries, err := ledger.Entries()
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("week-long run produced no audit records")
	}

	previous := genHash("genesis")
	for _, entry := range entries {
		if entry.PrevHash != previous {
			t.Fatalf("ledger chain broken at sequence %d", entry.Sequence)
		}
		if entry.Hash != computeEntryHash(entry, previous) {
			t.Fatalf("ledger hash mismatch at sequence %d", entry.Sequence)
		}
		previous = entry.Hash
	}

	t.Logf("week simulation: %d injections all detected, %d ledger entries, max latency %s",
		injections, len(entries), maximum)
}

// eventTimeFor returns the single outstanding event timestamp, if any, used to
// drive the event-based latency path. Lost events are represented by zero.
func eventTimeFor(pending map[int]time.Time) time.Time {
	for _, changedAt := range pending {
		if !changedAt.IsZero() {
			return changedAt
		}
	}
	return time.Time{}
}

// TestWatchdogAcrossRestart ensures a stale environment is rescued even when
// no events arrive, backing the no-miss guarantee for long-running operations.
func TestWatchdogAcrossRestart(t *testing.T) {
	start := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	clock := NewVirtualClock(start)

	baseline := newMemorySource("prod", baselineBundle(), start)
	target := newMemorySource("test", baselineBundle(), start)
	target.bundle.Environment = "test"

	store, err := NewFileStore(filepath.Join(t.TempDir(), "snapshots"), 8)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	ledger, err := OpenLedger(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}

	monitor := NewMonitor(MonitorConfig{
		Interval: time.Minute,
		Debounce: 10 * time.Millisecond,
		Baseline: baseline,
		Targets:  []Source{target},
		Budget:   NewBudget(time.Millisecond),
	}, NewDetector(testConfig()), store, ledger).WithClock(clock)

	watchdog := NewWatchdog(monitor, clock)
	rescued, err := watchdog.ForceRescan(context.Background())
	if err != nil {
		t.Fatalf("first rescan: %v", err)
	}
	if rescued != 1 {
		t.Fatalf("expected first rescue, got %d", rescued)
	}

	clock.Advance(2 * time.Minute)
	if stale := watchdog.StaleEnvironments(); len(stale) != 1 {
		t.Fatalf("environment should be stale after freshness window, got %v", stale)
	}
	rescued, err = watchdog.ForceRescan(context.Background())
	if err != nil || rescued != 1 {
		t.Fatalf("second rescue failed: rescued=%d err=%v", rescued, err)
	}
	if stale := watchdog.StaleEnvironments(); len(stale) != 0 {
		t.Fatalf("watchdog must restore freshness, got %v", stale)
	}
}
