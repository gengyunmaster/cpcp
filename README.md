# cpcp

cpcp is an open-source encrypted, content-addressed backup CLI written in modern C++. It supports local repositories on Windows, Linux, and macOS, with particular attention to interrupted transfers and recoverability.

The current implementation provides authenticated repository configuration, encrypted chunks and snapshots, deduplication, partial-snapshot recovery, and an independent Python reference recoverer. It has not received an independent security audit. Do not use cpcp as the only copy of important data. Filesystem durability support is determined by the measured platform matrix, not by the host operating-system name alone.

## Implemented capabilities

- C++23 CMake build with locked vcpkg dependencies and Debug/Release CI
- Argon2id password slots and authenticated configuration replicas
- Header export/import and configuration repair
- Fixed-size XChaCha20-Poly1305 chunks with read-back and content-ID validation
- Versioned zstd chunk envelopes and authenticated compressed snapshot batches
- Bounded `--jobs` compression workers with single-owner repository and journal state
- Throttled TTY progress on stderr with stage, files, bytes, and throughput; disabled by `--quiet`, CI, redirection, and structured output
- Symbolic-link capture and restore, recorded ownership, and explicit privileged-bit controls
- Bounded POSIX extended attributes with opt-in `--restore-xattrs`, plus selected Windows creation-time and native-attribute preservation
- Second-level file identities and streaming continuation records
- Encrypted snapshot streams, authenticated summaries, and bounded external chunk-set commitments
- Deduplicated `backup add` with source mutation detection and unsupported-entry policies
- Incremental source scans with explicit `source_reused_files` reporting and `--full-source-read`
- Authenticated root-relative exclusion globs with resume-safe policy records
- Space-first zstd level 22 by default, with `auto`/`off`, custom levels, and ordered path-regex rules
- Encrypted journals, bounded checkpoints, chunk-level resume, root remapping, status, and session discard
- Idempotent main/summary publication after interruption
- `backup check` with added/missing/type-changed detection, content identities, repository validation, and `--changes-only` filtering
- `snapshot list`, `show`, authenticated `ls` / `find` with entry-type filters, `diff`, and full or selective `restore`
- Restore dry-run planning, repeated `--path` selection, prefixed root selectors, deterministic name sanitization, and NDJSON path maps
- Backup dry-run plans that never create chunks, journals, sessions, or snapshots
- Authenticated snapshot tags and inherited `--password-fd` credentials
- Bounded JSON and streaming NDJSON snapshot-entry reports
- Structural and deep `repo verify`, with explicit authenticated validation-cache refresh
- `repo stats` with logical, stored, and filesystem-allocated byte accounting
- Snapshot retirement, optional count/UTC-calendar retention policies, conservative two-phase GC, and separate quarantine expiry
- Quarantine, `repair-summary`, `repair-config`, and `--no-parent` recovery
- Deterministic volatile/durable filesystem simulation and seeded failures
- Independent Python reference recovery and cross-implementation vectors
- Native durability probes and a MinGW cross-compilation check

Start with `docs/USER_GUIDE.md` for ordinary backup, checking, restoration, resume, and retention workflows. Contributor and format references are `docs/DESIGN.md`, `docs/CORE_FORMAT.md`, `docs/COMPRESSION.md`, `docs/JOURNAL_FORMAT.md`, `docs/VALIDATION_CACHE_FORMAT.md`, `docs/KEY_MANAGEMENT.md`, `docs/METADATA.md`, `docs/LIFECYCLE.md`, `docs/PLATFORM_DURABILITY.md`, and `docs/REPRODUCIBLE_BUILDS.md`.

## Prebuilt public-test binaries

The [GitHub Releases](https://github.com/gengyunmaster/cpcp/releases) page provides Linux x86-64, Windows x86-64, and macOS ARM64 archives with checksums, build information, licenses, and the independent recovery tool. The manual Release workflow runs native Release tests and a byte-for-byte rebuild comparison on each platform. See `docs/REPRODUCIBLE_BUILDS.md` for reproduction instructions and the limits of that guarantee.

Key-slot management includes `repo passwd`, additional passwords, high-entropy recovery keys, removal safeguards, and `repo rotate-epoch`. Slot changes do not revoke older configuration copies.

## Build

Requirements:

- CMake 3.25 or newer
- Ninja
- A compiler with reliable C++23 support
- vcpkg and its platform build prerequisites

Set `VCPKG_ROOT` to a vcpkg checkout, then run:

```bash
export VCPKG_ROOT=/path/to/vcpkg
cmake --preset dev
cmake --build --preset dev
ctest --preset dev
```

For an optimized build:

```bash
cmake --preset release
cmake --build --preset release
ctest --preset release
```

The manifest and builtin baseline in `vcpkg.json` lock all project dependencies.

CI runs Debug and Release builds on Ubuntu, Windows, and macOS, MinGW-static Windows builds, independent recovery tests, forced process-termination recovery, cppcheck static analysis, and dedicated Address/Undefined Behavior Sanitizer and Thread Sanitizer jobs. A weekly or manually dispatched `Extended Tests` workflow runs the large-file and multi-gigabyte-manifest tests on all three platforms. These are software-only checks and do not claim real-device power-loss or USB-disconnect qualification. Sanitizer presets are also available locally:

```bash
cmake --preset asan -DVCPKG_TARGET_TRIPLET=x64-linux
cmake --build --preset asan
ctest --preset asan
cmake --preset tsan -DVCPKG_TARGET_TRIPLET=x64-linux
cmake --build --preset tsan
ctest --preset tsan
```

## Basic workflow

Create a password file readable only by its owner, then initialize a repository:

```bash
build/dev/cpcp repo init /path/to/repository \
  --password-file /path/to/password-file \
  --kdf-memory 64MiB --kdf-iterations 3 --chunk-size 8MiB
```

Back up a directory and create another deduplicated snapshot:

```bash
build/dev/cpcp backup add /path/to/source \
  --repo /path/to/repository --password-file /path/to/password-file
```

Inspect and verify snapshots:

```bash
build/dev/cpcp snapshot list \
  --repo /path/to/repository --password-file /path/to/password-file --json
build/dev/cpcp snapshot show 1 \
  --repo /path/to/repository --password-file /path/to/password-file
build/dev/cpcp repo verify --deep \
  --repo /path/to/repository --password-file /path/to/password-file
```

Restore a complete snapshot or one root-relative file:

```bash
build/dev/cpcp snapshot restore latest --to /path/to/restored \
  --repo /path/to/repository --password-file /path/to/password-file
build/dev/cpcp snapshot restore 1 --root index:0 --path sub/file.txt \
  --to /path/to/restored --repo /path/to/repository \
  --password-file /path/to/password-file
```

Restore refuses to overwrite existing paths unless both `--overwrite` and `--yes` are supplied.

## Filesystem probe

```bash
build/dev/cpcp repo probe /path/to/directory --json
build/dev/cpcp repo probe /path/to/directory \
  --write-test --iterations 20 --size 1048576 --json
```

The default probe is read-only. `--write-test` explicitly authorizes uniquely named temporary probe files in the target directory.

## Independent recovery and vectors

Install the locked dependency from `tools/requirements.txt`, then run:

```bash
python3 tools/verify_crypto_vectors.py
python3 tools/test_reference_recoverer.py --cpcp build/dev/cpcp
```

The reference recoverer is read-only and lives in `tools/reference-recoverer/`. Its interface and security limitations are documented there.

CTest can enable it explicitly on supported platforms:

```bash
cmake --preset dev -DCPCP_ENABLE_REFERENCE_TESTS=ON -DCPCP_PYTHONPATH=/path/to/pynacl
cmake --build --preset dev
ctest --preset dev
```

For an optional multi-gigabyte synthetic manifest streaming stress test:

```bash
cmake --preset dev -DCPCP_ENABLE_STRESS_TESTS=ON
cmake --build --preset dev
ctest --preset dev -R multi-gigabyte
```

The manifest stress option is disabled in routine CI because of its I/O cost. A separate `CPCP_ENABLE_LARGE_FILE_TESTS` option enables a real sparse file larger than 4 GiB with 64 MiB chunks, backup, deep verification, and restoration. It runs in the Ubuntu development CI job and the extended workflow. `CPCP_ENABLE_PROCESS_KILL_TESTS` enables the forced process-termination recovery test on a native filesystem.

## License

MIT. See `LICENSE`.
