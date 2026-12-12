package drift

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// LoadBundle decodes a policy bundle from a JSON file.
func LoadBundle(path string) (*Bundle, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read bundle %q: %w", path, err)
	}
	var bundle Bundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		return nil, fmt.Errorf("decode bundle %q: %w", path, err)
	}
	if bundle.Environment == "" {
		return nil, fmt.Errorf("bundle %q is missing environment", path)
	}
	return &bundle, nil
}

// SaveBundle encodes a policy bundle to a JSON file with stable formatting.
func SaveBundle(path string, bundle *Bundle) error {
	if bundle.GeneratedAt.IsZero() {
		bundle.GeneratedAt = time.Now().UTC()
	}
	data, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return fmt.Errorf("encode bundle %q: %w", path, err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write bundle %q: %w", path, err)
	}
	return nil
}

// osStat is a thin wrapper kept small for test stubbing.
func osStat(path string) (os.FileInfo, error) {
	return os.Stat(path)
}
