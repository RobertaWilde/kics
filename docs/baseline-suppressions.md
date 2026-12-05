# Baseline Suppressions: Scope, Inheritance and Expiry

KICS baselines record reviewed findings as **suppressions**. The baseline
package (`pkg/baseline`) controls how far each suppression may travel so a
baseline copied into a new project no longer suppresses everything by
default.

## The suppression table

Every suppression is one row of four governing columns:

| Column          | Field           | Meaning                                             |
|-----------------|-----------------|-----------------------------------------------------|
| Suppression     | `queryID`, `similarityID`, `fileName` | What it matches (empty fields act as wildcards) |
| Scope           | `scope`         | `project` (default, never inherited) or `shared`    |
| Inheritance src | `inheritedFrom` | Project ID it was inherited from; empty = local     |
| Expiry          | `expiresAt`     | Optional RFC 3339 timestamp; the row lapses at it   |

Inheritance is resolved **at load time** into a flat set (`ResolvedSet`):
after `LoadFile`/`Resolve` there are no chains left, only effective rows.

## Inheritance rules

- A baseline lists parents under `inherits`; only the parent's **own**
  `shared` rows are inherited.
- **One level maximum**: rows a parent itself inherited
  (`inheritedFrom != ""`) never propagate further, so `A -> B -> C` gives C
  only B's own shared rows. Cycles terminate for the same reason.
- **Cross-project movement requires an explicit copy** (`Baseline.Import`).
  The copy is reset to `project` scope and keeps its original expiry, so a
  lapsed suppression cannot be revived by copying it.
- Expired rows are dropped during resolution; a local row shadows an
  inherited row with the same ID.

## Cleanup of stale suppressions

`Baseline.Prune(now, knownRules)` removes, in place:

- expired suppressions (`expiresAt` at or before `now`);
- suppressions whose `queryID` is absent from `knownRules` (rule deleted
  from the catalog);

and returns the removed rows with their reasons. Inherited rows are owned by
their source baseline and are never pruned downstream.

## File format and compatibility

Version 2 (current):

```json
{
  "version": 2,
  "projectID": "payments-service",
  "inherits": [{ "projectID": "org-shared", "path": "../shared/baseline.json" }],
  "suppressions": [
    {
      "id": "sup-9f2c",
      "queryID": "c1573577-e494-4417-8854-7e119368dc8b",
      "fileName": "main.tf",
      "scope": "shared",
      "expiresAt": "2027-06-01T00:00:00Z",
      "reason": "accepted risk, review before expiry"
    }
  ]
}
```

Legacy version 1 baselines — a bare JSON array of
`{queryID, similarityID, fileName}` entries — still load unchanged. Every
legacy entry is treated as `project`-scoped with no expiry, and saving
upgrades the file to version 2.

## Performance

Scope resolution is a single pass over all rows with map indexing; resolving
10,000 suppressions takes a few milliseconds, far under the 300 ms budget
(enforced by `TestResolve_PerformanceGate`).
