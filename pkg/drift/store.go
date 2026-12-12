package drift

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// Store persists per-environment snapshots so scans can detect incremental
// changes and survive process restarts without losing state.
type Store interface {
	Load(environment string) (*Snapshot, error)
	Save(snapshot Snapshot) error
}

// FileStore writes one JSON file per environment. A fixed pool of mutexes
// shards contention so unrelated environments never block each other, while
// writes for one environment are serialized. Files are replaced atomically via
// rename, so a crashed process can never leave a torn snapshot behind.
type FileStore struct {
	directory string
	shards    []sync.Mutex
}

// NewFileStore creates the persistence directory and returns a FileStore with
// the requested number of lock shards.
func NewFileStore(directory string, shardCount int) (*FileStore, error) {
	if shardCount <= 0 {
		shardCount = 16
	}
	if err := os.MkdirAll(directory, 0o750); err != nil {
		return nil, fmt.Errorf("create snapshot directory: %w", err)
	}
	return &FileStore{directory: directory, shards: make([]sync.Mutex, shardCount)}, nil
}

func (s *FileStore) shard(environment string) *sync.Mutex {
	hash := 0
	for _, char := range environment {
		hash = hash*31 + int(char)
	}
	if hash < 0 {
		hash = -hash
	}
	return &s.shards[hash%len(s.shards)]
}

func (s *FileStore) path(environment string) string {
	return filepath.Join(s.directory, environment+".json")
}

// Load reads the snapshot for an environment. A missing file returns nil
// without an error because a first scan legitimately has no prior state.
func (s *FileStore) Load(environment string) (*Snapshot, error) {
	lock := s.shard(environment)
	lock.Lock()
	defer lock.Unlock()

	data, err := os.ReadFile(s.path(environment))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read snapshot for %q: %w", environment, err)
	}
	var snapshot Snapshot
	if err := json.Unmarshal(data, &snapshot); err != nil {
		return nil, fmt.Errorf("decode snapshot for %q: %w", environment, err)
	}
	return &snapshot, nil
}

// Save persists a snapshot using write-temp-then-rename for atomicity.
func (s *FileStore) Save(snapshot Snapshot) error {
	lock := s.shard(snapshot.Environment)
	lock.Lock()
	defer lock.Unlock()

	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return fmt.Errorf("encode snapshot for %q: %w", snapshot.Environment, err)
	}
	target := s.path(snapshot.Environment)
	temp := target + ".tmp"
	if err := os.WriteFile(temp, data, 0o600); err != nil {
		return fmt.Errorf("write snapshot for %q: %w", snapshot.Environment, err)
	}
	if err := os.Rename(temp, target); err != nil {
		return fmt.Errorf("commit snapshot for %q: %w", snapshot.Environment, err)
	}
	return nil
}
