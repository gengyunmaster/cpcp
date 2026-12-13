# cpcp Retention and Garbage Collection

> Status: Implemented conservative retirement, two-phase GC, and quarantine expiry

## 1. Retirement

`snapshot forget <generation> --yes` withdraws the summary first and then moves the main stream into `trash/`. Chunks are untouched. `--dry-run` reports the pair without changing the repository. An authenticated maintenance transition is written before movement.

Retirement is idempotent across the summary/main interruption window: a subsequent invocation locates either object in its active or trash location and completes only the remaining move. Retired objects leave latest/parent selection and retained-reference enumeration. Missing historical parents after pruning are not, by themselves, treated as payload corruption.

## 2. GC safety and phases

`repo gc` requires exclusive lifecycle and backup-writer locks. Before moving or deleting anything it requires:

- an empty quarantine, including resolved maintenance records;
- no active or incomplete session files;
- every active summary and complete main manifest to authenticate and enumerate successfully;
- a complete reachable chunk set.

Any failure aborts collection. GC never treats incomplete reference enumeration as permission to delete.

Unreachable direct chunks move into `trash/` rather than being deleted immediately. Moving an object into `trash/` or `quarantine/` sets and flushes its transition timestamp, including when completing an interrupted move, so grace starts at transition rather than at the object's original modification time. Only a later explicit `repo gc --grace-seconds <n>` deletes trash entries whose transition timestamps satisfy the grace period. Zero is allowed for deliberate tests and operator-selected immediate cleanup. Dry-run performs all safety validation but does not move, delete, or create repository objects.

## 3. Quarantine expiry

`repo purge-quarantine` is a separate command with its own confirmation and grace period. It deletes expired quarantined bytes and maintenance records. It is required after resolved damage or retirement before GC can proceed. Active snapshots left damaged by quarantine still fail verification and block collection.

## 4. Optional retention policies

`repo prune` is an explicit, opt-in operation; cpcp does not start a scheduler or change retention silently. At least one of `--keep-last`, `--keep-daily`, `--keep-weekly`, or `--keep-monthly` is required.

`keep-last=N` keeps the newest N generations. Calendar rules keep the newest generation in each of the newest N populated UTC days, Monday-based weeks, or months. Multiple rules form a union. The newest active snapshot and newest complete snapshot are always retained in addition to those rules, including when a selected count is zero. Incomplete sessions block pruning so existing resume state is not invalidated.

Pruning only retires selected pairs through the authenticated, idempotent summary-first path. It never deletes chunks directly and does not run GC implicitly. `--dry-run` reports `kept` and `retired` generations without writes; application requires `--yes`. Space reclamation remains a later explicit quarantine-expiry and GC operation.

## 5. Validation

Tests cover dry-run non-mutation, retirement, reachable-object preservation, movement of unreachable objects, subsequent grace expiry, nonempty quarantine refusal, and active-session refusal. Retention tests cover count and UTC calendar buckets, rule unions, latest-active and latest-complete protection, missing-rule rejection, confirmation, and restoration of retained snapshots. The implementation intentionally blocks on any session rather than attempting to prove which unpublished objects are safe to collect.
