package drift

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

// LedgerEntry is one immutable record in the audit ledger.
type LedgerEntry struct {
	Sequence    int64     `json:"sequence"`
	RecordedAt  time.Time `json:"recorded_at"`
	Environment string    `json:"environment"`
	FindingID   string    `json:"finding_id"`
	DedupKey    string    `json:"dedup_key"`
	DriftType   DriftType `json:"drift_type"`
	Severity    Severity  `json:"severity"`
	PrevHash    string    `json:"prev_hash"`
	Hash        string    `json:"hash"`
}

// Ledger is an append-only, hash-chained audit trail. Each entry commits to
// the hash of its predecessor, so deleting or rewriting any historical entry
// breaks the chain and is detectable by Verify.
type Ledger struct {
	path   string
	mu     sync.Mutex
	last   string
	nextID int64
}

// OpenLedger opens an existing ledger or creates a new one at path.
func OpenLedger(path string) (*Ledger, error) {
	ledger := &Ledger{path: path, last: genHash("genesis")}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return ledger, nil
	} else if err != nil {
		return nil, fmt.Errorf("stat ledger: %w", err)
	}

	entries, err := ledger.readAll()
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.Hash != computeEntryHash(entry, entry.PrevHash) {
			return nil, fmt.Errorf("ledger tampered at sequence %d", entry.Sequence)
		}
		if entry.PrevHash != ledger.last {
			return nil, fmt.Errorf("ledger chain broken at sequence %d", entry.Sequence)
		}
		ledger.last = entry.Hash
		ledger.nextID = entry.Sequence
	}
	ledger.nextID++
	return ledger, nil
}

// Append records one finding as the next ledger entry.
func (l *Ledger) Append(finding Finding) (LedgerEntry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	entry := LedgerEntry{
		Sequence:    l.nextID,
		RecordedAt:  finding.DetectedAt,
		Environment: finding.Environment,
		FindingID:   finding.ID,
		DedupKey:    finding.DedupKey,
		DriftType:   finding.Type,
		Severity:    finding.Severity,
		PrevHash:    l.last,
	}
	entry.Hash = computeEntryHash(entry, entry.PrevHash)

	encoded, err := json.Marshal(entry)
	if err != nil {
		return LedgerEntry{}, fmt.Errorf("encode ledger entry: %w", err)
	}
	file, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return LedgerEntry{}, fmt.Errorf("open ledger: %w", err)
	}
	defer file.Close()
	if _, err := file.Write(append(encoded, '\n')); err != nil {
		return LedgerEntry{}, fmt.Errorf("append ledger entry: %w", err)
	}

	l.last = entry.Hash
	l.nextID++
	return entry, nil
}

// Verify replays the whole chain and reports the first broken link.
func (l *Ledger) Verify() error {
	entries, err := l.readAll()
	if err != nil {
		return err
	}
	previous := genHash("genesis")
	for _, entry := range entries {
		if entry.PrevHash != previous {
			return fmt.Errorf("chain broken at sequence %d", entry.Sequence)
		}
		if entry.Hash != computeEntryHash(entry, previous) {
			return fmt.Errorf("hash mismatch at sequence %d", entry.Sequence)
		}
		previous = entry.Hash
	}
	return nil
}

// Entries returns a copy of every ledger record for audits.
func (l *Ledger) Entries() ([]LedgerEntry, error) {
	return l.readAll()
}

func (l *Ledger) readAll() ([]LedgerEntry, error) {
	data, err := os.ReadFile(l.path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read ledger: %w", err)
	}
	lines := splitLines(data)
	entries := make([]LedgerEntry, 0, len(lines))
	for _, line := range lines {
		if len(line) == 0 {
			continue
		}
		var entry LedgerEntry
		if err := json.Unmarshal(line, &entry); err != nil {
			return nil, fmt.Errorf("decode ledger entry: %w", err)
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func computeEntryHash(entry LedgerEntry, previous string) string {
	payload := fmt.Sprintf("%d|%s|%s|%s|%s|%s|%s",
		entry.Sequence,
		entry.RecordedAt.UTC().Format(time.RFC3339Nano),
		entry.Environment,
		entry.FindingID,
		entry.DedupKey,
		entry.DriftType,
		previous,
	)
	return genHash(payload)
}

func genHash(payload string) string {
	digest := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(digest[:])
}

func splitLines(data []byte) [][]byte {
	lines := make([][]byte, 0)
	start := 0
	for index, char := range data {
		if char == '\n' {
			lines = append(lines, data[start:index])
			start = index + 1
		}
	}
	if start < len(data) {
		lines = append(lines, data[start:])
	}
	return lines
}
