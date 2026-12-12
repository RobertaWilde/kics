package drift

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func sampleFinding(environment string, id int) Finding {
	return Finding{
		ID:          "finding-id",
		DedupKey:    "EXEMPTION_LEAK|prod|POL-1|EXM-1",
		Type:        DriftExemptionLeak,
		Severity:    SeverityHigh,
		Environment: environment,
		DetectedAt:  time.Date(2026, 12, 12, 0, id, 0, 0, time.UTC),
	}
}

func TestLedgerAppendsAndVerifiesChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	ledger, err := OpenLedger(path)
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}

	for index := 1; index <= 10; index++ {
		if _, err := ledger.Append(sampleFinding("prod", index)); err != nil {
			t.Fatalf("append %d: %v", index, err)
		}
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("verify fresh ledger: %v", err)
	}

	reopened, err := OpenLedger(path)
	if err != nil {
		t.Fatalf("reopen ledger: %v", err)
	}
	entries, err := reopened.Entries()
	if err != nil {
		t.Fatalf("entries: %v", err)
	}
	if len(entries) != 10 {
		t.Fatalf("expected 10 entries, got %d", len(entries))
	}
	if entries[9].Sequence != 9 {
		t.Fatalf("sequence mismatch: %d", entries[9].Sequence)
	}
	if entries[0].PrevHash == "" || entries[0].Hash == "" {
		t.Fatal("ledger entries must carry hash-chain fields")
	}
}

func TestLedgerDetectsTampering(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	ledger, _ := OpenLedger(path)
	_, _ = ledger.Append(sampleFinding("prod", 1))
	_, _ = ledger.Append(sampleFinding("test", 2))

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	tampered := append([]byte{}, data...)
	tampered[len(tampered)-40] = flipByte(tampered[len(tampered)-40])
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatalf("write tampered ledger: %v", err)
	}

	if _, err := OpenLedger(path); err == nil {
		t.Fatal("tampered ledger must fail verification on reopen")
	}
}

func flipByte(value byte) byte {
	if value == 'a' {
		return 'b'
	}
	return 'a'
}
