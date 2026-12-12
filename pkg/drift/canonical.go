package drift

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
)

// volatilePaths are JSON-ish paths ignored in every comparison unless a caller
// overrides them. They carry no security semantics (timestamps, tool versions).
var volatilePaths = map[string]bool{
	"metadata.updated_at": true,
	"metadata.updated_by": true,
	"metadata.version":    true,
	"metadata.source":     true,
}

// normalize recursively converts a value into a deterministic, order-stable
// form: map keys are sorted, slices of comparable scalars are sorted, and
// volatile paths listed in ignore are dropped. The path argument is the dotted
// location of value within its document.
func normalize(value any, path string, ignore map[string]bool) any {
	if ignore[path] || volatilePaths[path] {
		return nil
	}
	switch typed := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		result := make(map[string]any, len(typed))
		for _, key := range keys {
			childPath := joinPath(path, key)
			if ignore[childPath] || volatilePaths[childPath] {
				continue
			}
			normalized := normalize(typed[key], childPath, ignore)
			if normalized != nil {
				result[key] = normalized
			}
		}
		return result
	case []any:
		normalized := make([]any, 0, len(typed))
		for _, item := range typed {
			normalized = append(normalized, normalize(item, path, ignore))
		}
		sortStableSlice(normalized)
		return normalized
	default:
		return value
	}
}

// sortStableSlice sorts a slice whose elements share a comparable type. Mixed or
// incomparable slices keep their original order so content is never hidden.
func sortStableSlice(values []any) {
	if len(values) < 2 {
		return
	}
	allStrings := true
	allNumbers := true
	for _, value := range values {
		if _, ok := value.(string); !ok {
			allStrings = false
		}
		if _, ok := value.(float64); !ok {
			allNumbers = false
		}
	}
	switch {
	case allStrings:
		sort.Slice(values, func(i, j int) bool {
			return values[i].(string) < values[j].(string)
		})
	case allNumbers:
		sort.Slice(values, func(i, j int) bool {
			return values[i].(float64) < values[j].(float64)
		})
	}
}

func joinPath(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}

// marshalCanonical renders a normalized value as deterministic JSON.
func marshalCanonical(value any) ([]byte, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return encoded, nil
}

// hash renders a value canonically and returns a hex SHA-256 digest.
func hash(value any) (string, error) {
	encoded, err := marshalCanonical(value)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

// buildIgnoreSet merges detector-wide and per-bundle ignore paths.
func buildIgnoreSet(defaults, perBundle []string) map[string]bool {
	ignore := make(map[string]bool, len(defaults)+len(perBundle))
	for _, key := range defaults {
		ignore[key] = true
	}
	for _, key := range perBundle {
		ignore[key] = true
	}
	return ignore
}

// fingerprintPolicy hashes a policy after dropping volatile fields so that
// semantically identical policies always share a fingerprint.
func fingerprintPolicy(policy Policy, ignore map[string]bool) (string, error) {
	canonical := map[string]any{
		"id":       policy.ID,
		"enforced": policy.Enforced,
		"rules":    normalize(policy.Rules, "rules", ignore),
		"metadata": normalize(policy.Metadata, "metadata", ignore),
	}
	return hash(canonical)
}

// fingerprintExemption hashes an exemption with its environment scope sorted.
func fingerprintExemption(exemption Exemption, ignore map[string]bool) (string, error) {
	environments := make([]any, 0, len(exemption.Environments))
	for _, env := range exemption.Environments {
		environments = append(environments, env)
	}
	canonical := map[string]any{
		"id":            exemption.ID,
		"policy_id":     exemption.PolicyID,
		"environments":  normalize(environments, "environments", ignore),
		"justification": exemption.Justification,
		"approved_by":   exemption.ApprovedBy,
	}
	if exemption.ExpiresAt != nil {
		canonical["expires_at"] = exemption.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z07:00")
	}
	return hash(canonical)
}

// fingerprintBundle hashes the complete policy and exemption content, excluding
// environment identity, revision and generation timestamp.
func fingerprintBundle(bundle *Bundle, ignore map[string]bool) (string, error) {
	policyHashes := make([]string, 0, len(bundle.Policies))
	for _, policy := range bundle.Policies {
		digest, err := fingerprintPolicy(policy, ignore)
		if err != nil {
			return "", err
		}
		policyHashes = append(policyHashes, digest)
	}
	exemptionHashes := make([]string, 0, len(bundle.Exemptions))
	for _, exemption := range bundle.Exemptions {
		digest, err := fingerprintExemption(exemption, ignore)
		if err != nil {
			return "", err
		}
		exemptionHashes = append(exemptionHashes, digest)
	}
	sort.Strings(policyHashes)
	sort.Strings(exemptionHashes)
	return hash(map[string]any{
		"policies":   strings.Join(policyHashes, "|"),
		"exemptions": strings.Join(exemptionHashes, "|"),
	})
}
