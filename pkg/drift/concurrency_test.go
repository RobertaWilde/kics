package drift

import (
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSingleFlightCollapsesConcurrentCalls(t *testing.T) {
	flight := NewSingleFlight()
	var executions int32

	const callers = 50
	entered := make(chan struct{}, callers)
	enteredWG := sync.WaitGroup{}
	enteredWG.Add(callers)
	release := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(callers)
	for index := 0; index < callers; index++ {
		go func() {
			defer wg.Done()
			entered <- struct{}{}
			enteredWG.Done()
			report, err := flight.Do("test", func() (*Report, error) {
				atomic.AddInt32(&executions, 1)
				<-release
				return &Report{Environment: "test"}, nil
			})
			if err != nil || report == nil || report.Environment != "test" {
				t.Errorf("unexpected shared result: %v %v", report, err)
			}
		}()
	}
	enteredWG.Wait()
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()

	if got := atomic.LoadInt32(&executions); got != 1 {
		t.Fatalf("expected exactly one underlying execution, got %d", got)
	}
}

func TestSingleFlightSeparatesDifferentKeys(t *testing.T) {
	flight := NewSingleFlight()
	var executions int32
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = flight.Do("a", func() (*Report, error) {
			atomic.AddInt32(&executions, 1)
			return nil, nil
		})
	}()
	go func() {
		defer wg.Done()
		_, _ = flight.Do("b", func() (*Report, error) {
			atomic.AddInt32(&executions, 1)
			return nil, nil
		})
	}()
	wg.Wait()

	if got := atomic.LoadInt32(&executions); got != 2 {
		t.Fatalf("different keys must run independently, got %d executions", got)
	}
}

func TestFileStoreConcurrentSaveLoad(t *testing.T) {
	store, err := NewFileStore(filepath.Join(t.TempDir(), "snapshots"), 4)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	const goroutines = 32
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for index := 0; index < goroutines; index++ {
		index := index
		go func() {
			defer wg.Done()
			environment := "env-" + string(rune('a'+index%4))
			snapshot := Snapshot{
				Environment: environment,
				Revision:    "rev",
				Fingerprint: "fp",
				ManifestSig: "sig",
				FindingIDs:  []string{"f1", "f2"},
			}
			if err := store.Save(snapshot); err != nil {
				t.Errorf("save: %v", err)
				return
			}
			loaded, err := store.Load(environment)
			if err != nil {
				t.Errorf("load: %v", err)
				return
			}
			if loaded == nil || loaded.Environment != environment {
				t.Errorf("loaded snapshot mismatch: %+v", loaded)
			}
		}()
	}
	wg.Wait()

	for index := 0; index < 4; index++ {
		environment := "env-" + string(rune('a'+index))
		loaded, err := store.Load(environment)
		if err != nil {
			t.Fatalf("final load %s: %v", environment, err)
		}
		if loaded == nil || loaded.ManifestSig != "sig" {
			t.Fatalf("final snapshot for %s was lost or corrupted", environment)
		}
	}
}

func TestConcurrentDetectorCompare(t *testing.T) {
	detector := NewDetector(testConfig())
	baseline := baselineBundle()
	target := baselineBundle()
	target.Environment = "test"

	const goroutines = 64
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for index := 0; index < goroutines; index++ {
		go func() {
			defer wg.Done()
			report, err := detector.Compare(baseline, target)
			if err != nil {
				t.Errorf("compare: %v", err)
				return
			}
			if report == nil {
				t.Error("nil report")
			}
		}()
	}
	wg.Wait()
}
