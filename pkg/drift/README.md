# Policy-as-Code Drift Detection

Detects compliance drift when a policy bundle deployed in one environment
diverges from the canonical baseline. The motivating failure is an exemption
granted in a non-production environment (for example `test`) being carried
into a production bundle, silently disabling a required control.

The package is a self-contained Go module that depends only on the standard
library, so it builds and tests independently of the KICS toolchain.

## Problem model

A `Bundle` is the full policy set deployed in one environment. It contains
`Policy` documents and scoped `Exemption` records. The detector compares every
environment bundle against a baseline and classifies drift into:

- `MISSING_POLICY` / `EXTRA_POLICY` — policy set membership changes.
- `POLICY_CONTENT_DRIFT` — same policy id, semantically different rules.
- `ENFORCEMENT_DISABLED` — an enforced baseline policy is turned off.
- `EXEMPTION_LEAK` — an exemption is active in an environment where exemptions
  are forbidden (the headline test-to-production gap).
- `EXEMPTION_SCOPE_EXPANDED` — an exemption covers environments beyond approval.
- `EXEMPTION_EXPIRED` / `EXEMPTION_UNMANAGED` — lifecycle and governance gaps.

## How each SLO is met and verified

### 1. Drift detectable with false-positive rate below 3%

Comparison runs on a **semantic canonical form**, not raw text. `canonical.go`
recursively sorts map keys, order-stabilizes scalar slices, and strips volatile
paths (for example `metadata.updated_at`) before hashing. Reordering rules or
bumping a timestamp therefore cannot raise a finding, while any real change to
an enforcement flag or rule value changes the fingerprint. Exemption leakage is
decided against an explicit environment allow-list, not a heuristic.

Verified by `TestFalsePositiveRate`, which runs 40 benign bundles that differ
only in ordering and volatile metadata and asserts a 0% false-positive rate,
plus `TestCompareAllowsExemptionInTestEnv` proving a legitimate test exemption
is not flagged as a leak.

### 2. Detection latency below five minutes

The `Monitor` uses two trigger paths: an event channel with debounce for the
fast path, and a periodic safety-net ticker whose `Interval` is required to be
below `MaxDetectionLatency` (5m). Even if every event is lost, the next tick
detects the change. Every finding records its change-to-detection latency and
`LatencySLO()` reports the maximum.

Verified by `TestMonitorDetectsDriftWithinLatencySLO` (event path),
`TestMonitorSafetyNetDetectsLostEvents` (lost-event path), and the week-long
simulation, whose observed maximum latency is one minute.

### 3. Scan overhead below 1.2x baseline

A cheap file-manifest signature (`ManifestSignature`, metadata only) detects
unchanged bundles and lets them skip full parsing. `Budget` measures scan cost
against a measured full-parse baseline and enforces the 1.2 ratio. Incremental
scans carry only a small constant cost.

Verified by `TestBudgetEnforcesOverheadLimit`, `TestBudgetRecordFillsStats`,
`TestManifestSignatureDetectsChanges`, and
`TestMonitorIncrementalScanSkipsUnchangedBundle`.

### 4. Race-free concurrent scans

`SingleFlight` collapses concurrent scans of the same environment into one
execution; `FileStore` shards per-environment locks and writes snapshots
atomically via temp-file plus rename; shared monitor state is mutex-guarded.

Verified with the Go race detector across the whole suite (`go test -race`),
plus `TestSingleFlightCollapsesConcurrentCalls` and
`TestFileStoreConcurrentSaveLoad`.

### 5. No missed drift for seven days

An append-only, hash-chained `Ledger` records each new finding so any deletion
or rewrite breaks a verifiable chain. A `Watchdog` force-rescans any
environment whose last successful scan exceeds the freshness window, so a lost
event cannot extend beyond one window.

Verified by `TestSevenDayNoMiss`, which drives the real scan path minute by
minute across a simulated week with 28 distinct injections (some with
deliberately lost events) and asserts every drift is detected, every latency is
within bound, and the ledger chain verifies; plus `TestLedgerDetectsTampering`
and `TestWatchdogAcrossRestart`.

## Layout

- `types.go` — domain model and configuration.
- `canonical.go` — deterministic normalization and content fingerprints.
- `detector.go` — baseline comparison and finding classification.
- `monitor.go` — event + safety-net scheduling, latency accounting.
- `watchdog.go` — freshness-based rescue scans.
- `budget.go` — manifest signature and overhead-ratio enforcement.
- `store.go`, `singleflight.go` — atomic persistence and scan coalescing.
- `ledger.go` — append-only hash-chained audit trail.
- `clock.go` — real and virtual clocks for deterministic scheduling tests.
- `cmd/driftctl` — `scan` and `monitor` command-line entry points.
- `examples/bundles` — baseline, test, and drifted-production sample bundles.

## Usage

One-shot comparison of a target environment against the production baseline:

```sh
go run ./cmd/driftctl scan \
  -baseline examples/bundles/prod.json \
  -target   examples/bundles/drifted-prod.json
```

The command exits `0` when no drift is found and `2` when findings are
reported. Long-running mode watches a directory of `<env>.json` bundles and
maintains snapshots plus an audit ledger under the state directory:

```sh
go run ./cmd/driftctl monitor -bundles examples/bundles -interval 1m
```
