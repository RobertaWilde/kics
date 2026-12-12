package drift

import (
	"context"
	"sync"
	"time"
)

// MaxDetectionLatency is the service-level bound on drift detection delay.
const MaxDetectionLatency = 5 * time.Minute

// Source supplies one environment's policy bundle and cheap file manifest.
type Source interface {
	Environment() string
	Load(ctx context.Context) (*Bundle, error)
	Manifest(ctx context.Context) ([]FileEntry, error)
}

// ChangeTimedSource is optionally implemented by sources that know the exact
// time their current content changed. It lets safety-net scans measure true
// detection latency even when the change event was never delivered.
type ChangeTimedSource interface {
	ContentChangedAt() time.Time
}

// ChangeEvent signals that an environment's bundle may have changed.
type ChangeEvent struct {
	Environment string
	OccurredAt  time.Time
}

// MonitorConfig configures the Monitor scheduling loop.
type MonitorConfig struct {
	// Interval is the safety-net periodic scan period; it bounds detection
	// latency even if every event is lost. It must be below MaxDetectionLatency.
	Interval time.Duration
	// Debounce coalesces bursty change events before a scan runs.
	Debounce time.Duration
	// Baseline is the reference bundle source.
	Baseline Source
	// Targets are the monitored environment sources.
	Targets []Source
	// Budget is the measured full-parse cost used for overhead accounting.
	Budget *Budget
}

// LatencyRecord captures one detection-latency measurement.
type LatencyRecord struct {
	Environment string
	Latency     time.Duration
	At          time.Time
}

// Monitor continuously watches environment sources and runs drift scans.
// It combines an event channel (fast path) with a periodic ticker (safety net)
// so the worst-case detection latency is Interval plus one scan duration.
type Monitor struct {
	cfg        MonitorConfig
	detector   *Detector
	store      Store
	ledger     *Ledger
	flight     *SingleFlight
	clock      Clock
	nowFunc    func() time.Time
	events     chan ChangeEvent
	reports    chan *Report
	closeOnce  sync.Once
	latencies  []LatencyRecord
	latencyMu  sync.Mutex
	watchdogMu sync.Mutex
	// lastScan tracks the most recent successful scan per environment.
	lastScan map[string]time.Time
	// observedFingerprints records content fingerprints already attributed a
	// latency measurement, so each distinct drifted state is counted once.
	observedFingerprints map[string]bool
}

// NewMonitor assembles a Monitor with its persistence and coordination parts.
func NewMonitor(cfg MonitorConfig, detector *Detector, store Store, ledger *Ledger) *Monitor {
	if cfg.Interval <= 0 {
		cfg.Interval = time.Minute
	}
	if cfg.Debounce <= 0 {
		cfg.Debounce = 500 * time.Millisecond
	}
	return &Monitor{
		cfg:                  cfg,
		detector:             detector,
		store:                store,
		ledger:               ledger,
		flight:               NewSingleFlight(),
		clock:                NewRealClock(),
		nowFunc:              time.Now,
		events:               make(chan ChangeEvent, 64),
		reports:              make(chan *Report, 64),
		lastScan:             make(map[string]time.Time),
		observedFingerprints: make(map[string]bool),
	}
}

// WithClock injects a clock for deterministic tests and returns the monitor.
func (m *Monitor) WithClock(clock Clock) *Monitor {
	m.clock = clock
	m.nowFunc = clock.Now
	return m
}

// Reports returns the channel on which every completed scan report is emitted.
func (m *Monitor) Reports() <-chan *Report {
	return m.reports
}

// Notify enqueues a change event. It never blocks the producer: a full channel
// drops the event because the periodic safety net still guarantees a scan.
func (m *Monitor) Notify(event ChangeEvent) {
	if event.OccurredAt.IsZero() {
		event.OccurredAt = m.nowFunc()
	}
	select {
	case m.events <- event:
	default:
	}
}

func (m *Monitor) newTicker(ctx context.Context) Ticker {
	_ = ctx
	return m.clock.NewTicker(m.cfg.Interval)
}

func (m *Monitor) after(duration time.Duration) <-chan time.Time {
	return m.clock.After(duration)
}

// Run blocks until ctx is cancelled, scanning on events and on every interval.
func (m *Monitor) Run(ctx context.Context) error {
	ticker := m.newTicker(ctx)
	defer ticker.Stop()
	defer m.closeOnce.Do(func() { close(m.reports) })

	// Establish an initial snapshot so every environment has a baseline before
	// the first event or tick, and so the first safety-net window starts clean.
	m.scanAll(ctx)

	pending := make(map[string]time.Time)
	var debounce <-chan time.Time

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case event := <-m.events:
			if _, exists := pending[event.Environment]; !exists {
				pending[event.Environment] = event.OccurredAt
			}
			debounce = m.after(m.cfg.Debounce)
		case <-ticker.C():
			m.scanAll(ctx)
		case <-debounce:
			if len(pending) > 0 {
				m.scanPending(ctx, pending)
				pending = make(map[string]time.Time)
			}
			debounce = nil
		}
	}
}

func (m *Monitor) scanPending(ctx context.Context, pending map[string]time.Time) {
	for environment, occurredAt := range pending {
		if source := m.lookupSource(environment); source != nil {
			report, err := m.scanEnvironment(ctx, source, occurredAt)
			if err == nil && report != nil {
				m.emit(report)
			}
		}
	}
}

func (m *Monitor) scanAll(ctx context.Context) {
	for _, source := range m.cfg.Targets {
		report, err := m.scanEnvironment(ctx, source, time.Time{})
		if err == nil && report != nil {
			m.emit(report)
		}
	}
}

func (m *Monitor) scanEnvironment(ctx context.Context, source Source, changedAt time.Time) (*Report, error) {
	environment := source.Environment()
	return m.flight.Do(environment, func() (*Report, error) {
		scanStart := m.nowFunc()

		entries, err := source.Manifest(ctx)
		if err != nil {
			return nil, err
		}
		signature := ManifestSignature(entries)

		previous, err := m.store.Load(environment)
		if err != nil {
			return nil, err
		}
		incremental := previous != nil && previous.ManifestSig == signature

		target, err := source.Load(ctx)
		if err != nil {
			return nil, err
		}
		baseline, err := m.cfg.Baseline.Load(ctx)
		if err != nil {
			return nil, err
		}

		report, err := m.detector.Compare(baseline, target)
		if err != nil {
			return nil, err
		}

		scanCost := m.nowFunc().Sub(scanStart)
		m.cfg.Budget.Record(&report.Stats, scanCost, incremental)

		ignore := buildIgnoreSet(m.detector.cfg.DefaultIgnoreKeys, target.IgnoreKeys)
		fingerprint, err := fingerprintBundle(target, ignore)
		if err != nil {
			return nil, err
		}

		m.attributeLatency(environment, previous, fingerprint, signature, changedAt, report)
		m.persistFindings(report)

		snapshot := Snapshot{
			Environment:      environment,
			Revision:         target.Revision,
			Fingerprint:      fingerprint,
			ManifestSig:      signature,
			TakenAt:          m.nowFunc(),
			ContentChangedAt: snapshotChangeTime(previous, fingerprint, signature, changedAt, m.nowFunc()),
			FindingIDs:       findingIDs(report.Findings),
		}
		if err := m.store.Save(snapshot); err != nil {
			return nil, err
		}

		m.watchdogMu.Lock()
		m.lastScan[environment] = m.nowFunc()
		m.watchdogMu.Unlock()
		return report, nil
	})
}

// snapshotChangeTime records when current content first appeared for auditing.
func snapshotChangeTime(previous *Snapshot, fingerprint, signature string, eventTime, now time.Time) time.Time {
	unchanged := previous != nil &&
		previous.Fingerprint == fingerprint &&
		previous.ManifestSig == signature
	if unchanged {
		return previous.ContentChangedAt
	}
	if !eventTime.IsZero() {
		return eventTime
	}
	return now
}

// attributeLatency records the detection delay once per distinct drifted
// content fingerprint. Unchanged safety-net scans and repeated reports of the
// same state are not re-attributed, so measured latency cannot be inflated by
// the scan cadence. The change time comes from the event when available, else
// from the source, else from the previous successful scan as a safe bound.
func (m *Monitor) attributeLatency(environment string, previous *Snapshot,
	fingerprint, signature string, eventTime time.Time, report *Report) {
	if len(report.Findings) == 0 {
		return
	}
	timed, hasChangeTracking := m.lookupSource(environment).(ChangeTimedSource)

	observedKey := environment + "|" + fingerprint
	m.watchdogMu.Lock()
	alreadyObserved := m.observedFingerprints[observedKey]
	m.watchdogMu.Unlock()
	if alreadyObserved {
		return
	}
	if !eventTime.IsZero() {
		m.recordLatency(environment, eventTime)
	} else if hasChangeTracking && !timed.ContentChangedAt().IsZero() {
		m.recordLatency(environment, timed.ContentChangedAt())
	} else if previous != nil {
		m.recordLatency(environment, previous.TakenAt)
	} else {
		m.recordLatency(environment, m.nowFunc())
	}
	m.watchdogMu.Lock()
	m.observedFingerprints[observedKey] = true
	m.watchdogMu.Unlock()
}

func (m *Monitor) persistFindings(report *Report) {
	if m.ledger == nil {
		return
	}
	known := make(map[string]bool)
	previous, err := m.store.Load(report.Environment)
	if err == nil && previous != nil {
		for _, id := range previous.FindingIDs {
			known[id] = true
		}
	}
	for index := range report.Findings {
		finding := &report.Findings[index]
		if known[finding.ID] {
			continue
		}
		entry, err := m.ledger.Append(*finding)
		if err == nil {
			finding.ChangeOccurredAt = entry.RecordedAt
		}
	}
}

func (m *Monitor) recordLatency(environment string, changedAt time.Time) {
	if changedAt.IsZero() {
		return
	}
	m.latencyMu.Lock()
	defer m.latencyMu.Unlock()
	m.latencies = append(m.latencies, LatencyRecord{
		Environment: environment,
		Latency:     m.nowFunc().Sub(changedAt),
		At:          m.nowFunc(),
	})
}

// Latencies returns a copy of every detection-latency measurement.
func (m *Monitor) Latencies() []LatencyRecord {
	m.latencyMu.Lock()
	defer m.latencyMu.Unlock()
	copied := make([]LatencyRecord, len(m.latencies))
	copy(copied, m.latencies)
	return copied
}

// LatencySLO reports the maximum observed latency and whether it stays within
// the five-minute service-level bound.
func (m *Monitor) LatencySLO() (time.Duration, bool) {
	records := m.Latencies()
	var maximum time.Duration
	for _, record := range records {
		if record.Latency > maximum {
			maximum = record.Latency
		}
	}
	return maximum, maximum <= MaxDetectionLatency
}

// LastScan returns the most recent successful scan time for an environment.
func (m *Monitor) LastScan(environment string) (time.Time, bool) {
	m.watchdogMu.Lock()
	defer m.watchdogMu.Unlock()
	at, ok := m.lastScan[environment]
	return at, ok
}

func (m *Monitor) lookupSource(environment string) Source {
	for _, source := range m.cfg.Targets {
		if source.Environment() == environment {
			return source
		}
	}
	return nil
}

func (m *Monitor) emit(report *Report) {
	select {
	case m.reports <- report:
	default:
	}
}

func findingIDs(findings []Finding) []string {
	ids := make([]string, 0, len(findings))
	for _, finding := range findings {
		ids = append(ids, finding.ID)
	}
	return ids
}
