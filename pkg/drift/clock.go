package drift

import (
	"context"
	"sync"
	"time"
)

// Ticker abstracts time.Ticker so the Monitor can be driven by a virtual clock
// in tests without sleeping for real intervals.
type Ticker interface {
	C() <-chan time.Time
	Stop()
}

// Clock abstracts time primitives the Monitor depends on.
type Clock interface {
	Now() time.Time
	After(duration time.Duration) <-chan time.Time
	NewTicker(duration time.Duration) Ticker
}

// realClock wraps the standard library time functions.
type realClock struct{}

// NewRealClock returns a Clock backed by wall-clock time.
func NewRealClock() Clock {
	return realClock{}
}

func (realClock) Now() time.Time {
	return time.Now()
}

func (realClock) After(duration time.Duration) <-chan time.Time {
	return time.After(duration)
}

func (realClock) NewTicker(duration time.Duration) Ticker {
	return &realTicker{ticker: time.NewTicker(duration)}
}

type realTicker struct {
	ticker *time.Ticker
}

func (t *realTicker) C() <-chan time.Time {
	return t.ticker.C
}

func (t *realTicker) Stop() {
	t.ticker.Stop()
}

// virtualClock is a manually advanced clock for deterministic scheduling tests.
type virtualClock struct {
	mu      sync.Mutex
	current time.Time
	tickers []*virtualTicker
	timers  []*virtualTimer
}

type virtualTicker struct {
	ch      chan time.Time
	period  time.Duration
	next    time.Time
	clock   *virtualClock
	stopped bool
}

type virtualTimer struct {
	ch     chan time.Time
	fireAt time.Time
	done   bool
}

// NewVirtualClock returns a controllable clock starting at the given instant.
func NewVirtualClock(start time.Time) *virtualClock {
	return &virtualClock{
		current: start,
	}
}

func (c *virtualClock) lock()   { c.mu.Lock() }
func (c *virtualClock) unlock() { c.mu.Unlock() }

func (c *virtualClock) Now() time.Time {
	c.lock()
	defer c.unlock()
	return c.current
}

func (c *virtualClock) After(duration time.Duration) <-chan time.Time {
	c.lock()
	defer c.unlock()
	timer := &virtualTimer{
		ch:     make(chan time.Time, 4096),
		fireAt: c.current.Add(duration),
	}
	c.timers = append(c.timers, timer)
	return timer.ch
}

func (c *virtualClock) NewTicker(duration time.Duration) Ticker {
	c.lock()
	defer c.unlock()
	ticker := &virtualTicker{
		ch:     make(chan time.Time, 1024),
		period: duration,
		next:   c.current.Add(duration),
		clock:  c,
	}
	c.tickers = append(c.tickers, ticker)
	return ticker
}

// Advance moves the clock forward and synchronously fires due timers and
// tickers. It runs on the test goroutine while the component under test runs
// separately, so a blocking send parks the test until the consumer reads.
func (c *virtualClock) Advance(duration time.Duration) {
	c.lock()
	target := c.current.Add(duration)

	// Compute every due tick and timer against the target instant first.
	pendingTicks := make([]*virtualTicker, 0)
	for _, ticker := range c.tickers {
		if ticker.stopped {
			continue
		}
		fired := false
		for !ticker.next.After(target) {
			fired = true
			ticker.next = ticker.next.Add(ticker.period)
		}
		if fired {
			pendingTicks = append(pendingTicks, ticker)
		}
	}

	pending := c.timers
	c.timers = nil
	pendingTimers := make([]*virtualTimer, 0)
	for _, timer := range pending {
		if timer.done {
			continue
		}
		if !timer.fireAt.After(target) {
			timer.done = true
			pendingTimers = append(pendingTimers, timer)
		} else {
			c.timers = append(c.timers, timer)
		}
	}

	// Advance the visible clock before delivering so a consumer reacting to a
	// tick or timer already observes the new (target) time.
	c.current = target
	c.unlock()

	// Deliver without holding the clock lock and without blocking: a consumer
	// that has not drained a previous tick simply keeps the pending signal, and
	// the next Advance coalesces missed periods like a real time.Ticker.
	for _, ticker := range pendingTicks {
		select {
		case ticker.ch <- target:
		default:
		}
	}
	for _, timer := range pendingTimers {
		select {
		case timer.ch <- target:
		default:
		}
	}
}

func (t *virtualTicker) C() <-chan time.Time {
	return t.ch
}

func (t *virtualTicker) Stop() {
	t.clock.lock()
	t.stopped = true
	t.clock.unlock()
}

// FileSource loads a bundle JSON file and derives its manifest from disk.
type FileSource struct {
	environment string
	path        string
	clock       Clock
}

// NewFileSource builds a Source backed by one bundle file.
func NewFileSource(environment, path string, clock Clock) *FileSource {
	if clock == nil {
		clock = NewRealClock()
	}
	return &FileSource{environment: environment, path: path, clock: clock}
}

// Environment returns the environment name this source serves.
func (s *FileSource) Environment() string {
	return s.environment
}

// Load reads and decodes the bundle file.
func (s *FileSource) Load(_ context.Context) (*Bundle, error) {
	return LoadBundle(s.path)
}

// Manifest returns filesystem metadata used by the cheap change signature.
func (s *FileSource) Manifest(_ context.Context) ([]FileEntry, error) {
	info, err := osStat(s.path)
	if err != nil {
		return nil, err
	}
	return []FileEntry{{
		Path:    s.path,
		Size:    info.Size(),
		ModTime: info.ModTime(),
	}}, nil
}
