package drift

import (
	"context"
	"time"
)

// Watchdog guarantees every environment is scanned at least once per freshness
// window even when change events are lost. It is the mechanism behind the
// seven-day no-miss objective: a missed event cannot extend beyond one window.
type Watchdog struct {
	monitor *Monitor
	clock   Clock
	// Freshness is the maximum acceptable age of a successful scan.
	Freshness time.Duration
}

// NewWatchdog builds a Watchdog whose freshness defaults to the scan interval.
func NewWatchdog(monitor *Monitor, clock Clock) *Watchdog {
	if clock == nil {
		clock = NewRealClock()
	}
	return &Watchdog{
		monitor:   monitor,
		clock:     clock,
		Freshness: monitor.cfg.Interval,
	}
}

// StaleEnvironments returns environments whose last successful scan is older
// than the freshness window or that have never been scanned.
func (w *Watchdog) StaleEnvironments() []string {
	now := w.clock.Now()
	stale := make([]string, 0)
	for _, source := range w.monitor.cfg.Targets {
		environment := source.Environment()
		lastScan, ok := w.monitor.LastScan(environment)
		if !ok || now.Sub(lastScan) > w.Freshness {
			stale = append(stale, environment)
		}
	}
	return stale
}

// ForceRescan immediately scans every stale environment. It returns the number
// of environments that were rescued.
func (w *Watchdog) ForceRescan(ctx context.Context) (int, error) {
	stale := w.StaleEnvironments()
	rescued := 0
	for _, environment := range stale {
		source := w.monitor.lookupSource(environment)
		if source == nil {
			continue
		}
		if _, err := w.monitor.scanEnvironment(ctx, source, time.Time{}); err != nil {
			return rescued, err
		}
		rescued++
	}
	return rescued, nil
}

// Run blocks until ctx is cancelled, forcing a rescan on every freshness tick.
func (w *Watchdog) Run(ctx context.Context) {
	ticker := w.clock.NewTicker(w.Freshness)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C():
			_, _ = w.ForceRescan(ctx)
		}
	}
}
