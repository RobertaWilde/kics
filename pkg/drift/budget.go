package drift

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"time"
)

// DefaultOverheadLimit is the maximum allowed ratio of scan cost to baseline.
const DefaultOverheadLimit = 1.2

// FileEntry is one file in a bundle's on-disk manifest.
type FileEntry struct {
	Path    string
	Size    int64
	ModTime time.Time
}

// ManifestSignature is a cheap digest over file names, sizes and modification
// times. Computing it touches only filesystem metadata, so it is far cheaper
// than parsing and canonicalizing full policy documents.
func ManifestSignature(entries []FileEntry) string {
	ordered := make([]FileEntry, len(entries))
	copy(ordered, entries)
	sort.Slice(ordered, func(i, j int) bool {
		return ordered[i].Path < ordered[j].Path
	})
	hasher := sha256.New()
	for _, entry := range ordered {
		hasher.Write([]byte(entry.Path))
		hasher.Write([]byte{0})
		hasher.Write([]byte(entry.ModTime.UTC().Format(time.RFC3339Nano)))
		hasher.Write([]byte{0})
		hasher.Write([]byte(strconv.FormatInt(entry.Size, 10)))
	}
	return hex.EncodeToString(hasher.Sum(nil))
}

// Budget measures the cost of a scan against the measured baseline cost of a
// full parse. Incremental scans that only compare manifest signatures add a
// small constant cost, keeping the ratio well below the 1.2 limit.
type Budget struct {
	// Limit is the maximum allowed overhead ratio.
	Limit float64
	// BaselineCost is the measured duration of one full bundle parse.
	BaselineCost time.Duration
}

// NewBudget builds a Budget with the standard 1.2 overhead limit.
func NewBudget(baselineCost time.Duration) *Budget {
	return &Budget{Limit: DefaultOverheadLimit, BaselineCost: baselineCost}
}

// Ratio returns scanCost divided by the baseline cost. A zero baseline returns
// zero so callers never divide by an unmeasured value.
func (b *Budget) Ratio(scanCost time.Duration) float64 {
	if b.BaselineCost <= 0 {
		return 0
	}
	return float64(scanCost) / float64(b.BaselineCost)
}

// Within reports whether scanCost respects the overhead limit.
func (b *Budget) Within(scanCost time.Duration) bool {
	if b.BaselineCost <= 0 {
		return true
	}
	return b.Ratio(scanCost) <= b.Limit
}

// Record fills the overhead fields on a Stats value from measured durations.
func (b *Budget) Record(stats *Stats, scanCost time.Duration, incremental bool) {
	stats.BaselineDuration = b.BaselineCost
	stats.OverheadRatio = b.Ratio(scanCost)
	stats.Incremental = incremental
}
