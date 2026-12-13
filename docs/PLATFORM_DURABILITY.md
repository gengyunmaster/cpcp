# Platform Durability Contract

> Status: Implemented platform contract, historical native observations, and current software-test scope

This document distinguishes implementation intent from observed results. Passing an API call is not proof of physical durability. No entry implies protection against a device that ignores flush commands or corrupts data silently.

## 1. Required operation contracts

| Operation | Required behavior | Current implementation |
| --- | --- | --- |
| Create temporary file | New regular file, no symlink following, owner-only initial permissions where supported | POSIX `open(O_CREAT\|O_EXCL\|O_NOFOLLOW, 0600)`; Windows `CreateFileW(CREATE_NEW)` |
| Write | Loop over short writes, retry interrupted POSIX calls, fail on zero progress | POSIX `write`; Windows `WriteFile` |
| File flush | Request persistence of file data and required metadata before publication | Linux `fsync`; macOS `F_FULLFSYNC`; Windows `FlushFileBuffers` |
| Read-back | Read the complete object and compare or authenticate before publication | Native sequential reads with exact-length and trailing-data checks |
| Publish immutable object | Atomic within one filesystem and never replace an existing destination | Linux `renameat2(RENAME_NOREPLACE)`; macOS `renamex_np(RENAME_EXCL)`; Windows `MoveFileExW(WRITE_THROUGH)` without replacement |
| Directory synchronization | Request persistence of affected directory entries after publication | POSIX directory `fsync`; macOS `F_FULLFSYNC`; Windows `CreateFileW(GENERIC_WRITE, FILE_FLAG_BACKUP_SEMANTICS)` followed by `FlushFileBuffers` |
| Configuration replacement | Complete old or new configuration, never a torn active file | Flushed temporary files, independent atomic replacement of two replicas, directory synchronization, authenticated revisions, and explicit repair |
| Locking | Reliable lifecycle and writer exclusion for mutation | Shared lifecycle locks, exclusive backup-writer locks, exclusive maintenance locks, and a separate cache-writer lock; unsupported locking fails mutation |

Unsupported operations return errors. The implementation must not replace no-replace publication with overwriting `rename`, and must not treat a directory flush as a substitute for flushing file contents.

## 2. Automated native probe

Read-only inspection:

```bash
cpcp repo probe /path/to/directory --json
```

Explicit temporary-file write testing:

```bash
cpcp repo probe /path/to/directory \
  --write-test --iterations 20 --size 1048576 --json
```

The write test creates only uniquely named `cpcp-probe-*` files. For each iteration it performs create, write, file flush, close, full read-back, byte comparison, no-replace publication, directory synchronization, and cleanup. It returns exit code 1 when a required check fails.

The probe does not test power loss, USB disconnects, concurrent locks, configuration replacement, or physical media health. Read-back may hit the operating-system page cache.

## 3. Observed Linux result

| Field | Value |
| --- | --- |
| Date | 2026-11-23 |
| Host platform | Ubuntu 24.04 userspace, Linux 6.8.0-147-generic, x86-64 |
| Compiler | GCC 13.3.0 |
| Filesystem | ext4 on `/dev/sda1`, local build environment |
| API sequence | As implemented in `src/platform/binary_file.cpp` |
| Result | All read-only and write-test checks passed |
| Limitations | No forced power loss, USB bridge, external HDD, network filesystem, or physical-media verification |

Twenty write-test iterations with a 1,048,576-byte payload produced these aggregate nanosecond timings:

| Stage | Aggregate ns |
| --- | ---: |
| Write | 26,373,342 |
| File flush | 191,770,490 |
| Read-back and comparison | 66,715,660 |
| No-replace publication | 3,646,206 |
| Directory synchronization | 81,301,547 |

These measurements describe this run only. They are not performance targets and do not establish hardware durability.

Additional five-iteration Release probes compared candidate chunk-sized payloads. Values below are aggregate nanoseconds for all five iterations:

| Payload | Write | Flush | Read-back | Publish | Directory sync |
| --- | ---: | ---: | ---: | ---: | ---: |
| 4 MiB | 23,124,701 | 64,511,716 | 33,487,703 | 672,438 | 13,302,138 |
| 8 MiB | 34,999,383 | 85,778,771 | 46,594,539 | 517,227 | 12,203,655 |
| 16 MiB | 71,966,779 | 133,484,678 | 96,436,258 | 427,436 | 12,417,798 |

This small virtualized-disk sample is insufficient to choose a production chunk size. Physical source and repository devices, small files, memory pressure, and any future content-defined chunking design require separate benchmarks.

## 4. M1 verification record

The finalized M1 implementation passed:

- 64/64 Debug tests, including the independent Python reference recoverer;
- 64/64 Release tests, including the independent Python reference recoverer;
- independent content-ID, AEAD, secretstream, and BLAKE2b KDF vectors;
- MinGW compilation of all C++ production and test sources, including the large-manifest stress source;
- an opt-in synthetic manifest streaming test that wrote, read, authenticated, and validated more than 3.4 GB of snapshot ciphertext.

Routine push CI runs the complete native suites, independent recovery on Linux and macOS, and forced process-termination recovery. The separately scheduled or manually dispatched `Extended Tests` workflow runs the large-file and multi-gigabyte-manifest tests on Linux, Windows, and macOS.

These are software tests only. The project does not claim to have passed real-device power-loss, USB disconnect, hardware-fault, or physical-media tests.

## 5. Platform matrix

| Platform and filesystem | File flush | No-replace publication | Directory sync | Forced crash | Status |
| --- | --- | --- | --- | --- | --- |
| Linux ext4, build environment | Passed | Passed | Passed | Forced process-termination recovery passed in CI | Native backup, restore, and recovery tests passed; no power-loss claim |
| Linux XFS/Btrfs | Not separately qualified | Not separately qualified | Not separately qualified | Not separately qualified | Unverified for those filesystems |
| Linux FAT/exFAT | Not separately qualified | Not separately qualified | Not separately qualified | Not separately qualified | Unverified; initialization rejects capabilities that fail the probe |
| macOS, GitHub native CI | Native tests passed | Native tests passed | Native tests passed | Forced process-termination recovery passed in CI | Exact mount/device durability and power loss remain unverified |
| Windows, GitHub native CI | Native tests passed | Native tests passed | Native tests passed | Forced process-termination recovery passed in CI | Native repository mutation is exercised; power-loss durability remains unverified |
| Network filesystems | Not run | Not run | Not run | Not run | Unsupported until independently verified |

## 6. Windows safe restore traversal evaluation

String normalization alone is not a sufficient traversal defense. Windows restore must consider junctions and reparse points, directory replacement races, case collisions, 8.3 aliases, trailing spaces or dots, reserved device names, alternate data stream separators, and `\\?\` or `\\.\` path namespaces.

Three implementation approaches were evaluated:

- Repeated `CreateFileW` path checks are portable but leave time-of-check/time-of-use gaps unless each component is opened with `FILE_FLAG_OPEN_REPARSE_POINT`, its attributes and identity are verified, and parent directories are pinned against replacement. Public Win32 APIs do not provide a general parent-handle-relative create equivalent to POSIX `openat`.
- Component-wise directory handles with reparse-point inspection use documented APIs but still require adversarial tests for parent replacement and sharing semantics. This is the first M1 prototype path, not an assumed guarantee.
- `NtCreateFile` with `RootDirectory` provides the desired handle-relative model but relies on native API contracts. It may be adopted only behind `platform::SafeDirectory`, with a documented Windows version matrix, dynamic API availability checks, and adversarial conformance tests.

Until one approach passes those tests, cpcp must not claim strong hostile-destination traversal protection on Windows. A conservative restore into a newly created destination with no concurrent untrusted writers is an acceptable explicitly documented fallback; silently following a reparse point is not.

## 7. Ongoing conformance requirements

- Run native tests on every declared filesystem and record OS, kernel, mount options, and storage class.
- Exercise failure after each write, flush, publication, and directory-sync step.
- Keep forced process-termination and reproducible simulated persistence schedules in software CI; neither is a real power-loss test.
- Document forced power-loss methodology and results separately from automated tests.
- Maintain configuration replacement, lock-scope, cancellation, and read-only media tests as those implementations evolve.
- Treat untested configurations as unverified rather than assigning them Linux ext4's result.

## 8. Historical M2–M3 verification record

- The completed M2 push passed all eight GitHub Actions jobs: Ubuntu, Windows MinGW, and macOS Debug/Release, plus ASan/UBSan and TSan.
- The M3 local Release suite passed 99/99 tests, including independent Python recovery, multi-slot configuration, compression, retention, metadata, and restore-planning tests.
- A real sparse file larger than 4 GiB passed backup, deep verification, and restoration with 64 MiB chunks.
- The synthetic manifest test authenticated more than 2 GiB of logical JSON while CPZ1 reduced its physical size substantially; the assertion measures logical and stored sizes separately.
- Native Windows repository mutation uses directory-handle `FlushFileBuffers` and is covered by native CI. Cross-platform CI results do not turn unmeasured power-loss behavior into a durability guarantee.

The counts above belong to historical milestones and are not a current-HEAD test inventory. Current CI runs the native suites, cppcheck, ASan/UBSan, TSan, independent recovery, and forced process-termination recovery; scheduled extended tests cover large files and multi-gigabyte manifests. None of these is a real-device disconnect or power-loss test.
