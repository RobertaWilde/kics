package drift

import (
	"testing"
	"time"
)

func TestNormalizeSortsMapKeysAndScalars(t *testing.T) {
	left := map[string]any{
		"b": []any{"z", "a", "m"},
		"a": float64(2),
		"nested": map[string]any{
			"z": true,
			"a": true,
		},
	}
	right := map[string]any{
		"nested": map[string]any{
			"a": true,
			"z": true,
		},
		"a": float64(2),
		"b": []any{"a", "m", "z"},
	}

	leftHash, err := hash(normalize(left, "", nil))
	if err != nil {
		t.Fatalf("hash left: %v", err)
	}
	rightHash, err := hash(normalize(right, "", nil))
	if err != nil {
		t.Fatalf("hash right: %v", err)
	}
	if leftHash != rightHash {
		t.Fatalf("ordering differences must not change fingerprint: %s != %s", leftHash, rightHash)
	}
}

func TestNormalizeDropsVolatilePaths(t *testing.T) {
	ignore := map[string]bool{}
	first := map[string]any{
		"rules": map[string]any{"enforced": true},
		"metadata": map[string]any{
			"updated_at": "2026-12-01T00:00:00Z",
			"owner":      "security",
		},
	}
	second := map[string]any{
		"rules": map[string]any{"enforced": true},
		"metadata": map[string]any{
			"updated_at": "2026-12-12T00:00:00Z",
			"owner":      "security",
		},
	}

	firstHash, _ := hash(normalize(first, "", ignore))
	secondHash, _ := hash(normalize(second, "", ignore))
	if firstHash != secondHash {
		t.Fatal("volatile metadata changes must not produce drift")
	}
}

func TestNormalizeKeepsSecurityMeaning(t *testing.T) {
	enforced := map[string]any{"rules": map[string]any{"enforced": true}}
	disabled := map[string]any{"rules": map[string]any{"enforced": false}}

	enforcedHash, _ := hash(normalize(enforced, "", nil))
	disabledHash, _ := hash(normalize(disabled, "", nil))
	if enforcedHash == disabledHash {
		t.Fatal("a real enforcement change must produce a different fingerprint")
	}
}

func TestFingerprintExemptionSortsEnvironments(t *testing.T) {
	expiry := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	first := Exemption{
		ID: "EXM-1", PolicyID: "POL-1",
		Environments: []string{"prod", "test"},
		ExpiresAt:    &expiry,
	}
	second := first
	second.Environments = []string{"test", "prod"}

	ignore := map[string]bool{}
	firstHash, err := fingerprintExemption(first, ignore)
	if err != nil {
		t.Fatalf("fingerprint first: %v", err)
	}
	secondHash, err := fingerprintExemption(second, ignore)
	if err != nil {
		t.Fatalf("fingerprint second: %v", err)
	}
	if firstHash != secondHash {
		t.Fatal("environment ordering must not change exemption fingerprint")
	}
}
