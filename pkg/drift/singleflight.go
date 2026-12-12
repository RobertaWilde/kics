package drift

import "sync"

// call represents one in-flight duplicated work item and its waiting callers.
type call struct {
	done   chan struct{}
	report *Report
	err    error
}

// SingleFlight collapses concurrent scans of the same environment into one
// execution. Callers with the same key share a single result, eliminating the
// read-modify-write race that independent concurrent scans would create.
type SingleFlight struct {
	mu    sync.Mutex
	calls map[string]*call
}

// NewSingleFlight builds an empty SingleFlight coordinator.
func NewSingleFlight() *SingleFlight {
	return &SingleFlight{calls: make(map[string]*call)}
}

// Do runs fn once for a given key while other callers wait. Every caller
// receives the same report and error, and shared fields are read while the
// mutex is held, so concurrent calls are race-free.
func (s *SingleFlight) Do(key string, fn func() (*Report, error)) (*Report, error) {
	s.mu.Lock()
	if ongoing, ok := s.calls[key]; ok {
		done := ongoing.done
		s.mu.Unlock()
		<-done
		s.mu.Lock()
		report, err := ongoing.report, ongoing.err
		s.mu.Unlock()
		return report, err
	}

	ongoing := &call{done: make(chan struct{})}
	s.calls[key] = ongoing
	s.mu.Unlock()

	ongoing.report, ongoing.err = fn()
	close(ongoing.done)

	s.mu.Lock()
	delete(s.calls, key)
	s.mu.Unlock()

	return ongoing.report, ongoing.err
}
