// Package drift detects policy-as-code drift between environments.
//
// The core problem it solves is a compliance gap where an exemption granted
// in a non-production environment (for example test or staging) is carried
// into a production policy bundle. The package compares every environment
// bundle against a canonical baseline and reports structural drift:
// missing or weakened policies, content changes, enforcement disablement and
// exemption leakage, scope expansion or expiry.
//
// The design is driven by five service-level objectives:
//
//   - Detectability with a false-positive rate below 3%: semantic
//     canonicalization removes ordering and volatile-field noise before
//     comparison, and exemption leakage is decided against an explicit
//     environment allow-list rather than heuristics.
//   - Detection latency below five minutes: the Monitor combines an event
//     channel with a periodic safety-net ticker, and every finding records
//     the latency between the source change and its detection.
//   - Scan overhead below 1.2 times baseline: unchanged bundles are detected
//     with a cheap file-manifest signature and skip full parsing; a Budget
//     enforces the measured cost ratio.
//   - Race-free concurrent scans: per-environment sharded locking, atomic
//     snapshot writes and single-flight collapse of duplicate scans.
//   - No missed drift for seven days: an append-only hash-chained ledger and
//     a watchdog safety net make every detection auditable and guarantee a
//     scan runs even when events are lost.
package drift
