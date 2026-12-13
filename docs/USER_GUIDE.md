# cpcp User Guide

This guide describes the current source-tree version of cpcp. Older published binaries may not support every option shown here. Run `cpcp --version` and `cpcp <resource> <action> --help` to check a particular binary.

## 1. What cpcp does

cpcp creates encrypted, deduplicated backups in a local directory called a **repository**. The repository can reside on an internal disk or a directly attached external disk. Windows, Linux, and macOS are supported by the build and test matrix, subject to the filesystem limitations in `PLATFORM_DURABILITY.md`.

cpcp is not a synchronization tool. It does not continuously watch directories, delete source files, or copy changes back to the source. Every successful `backup add` creates a new point-in-time snapshot; earlier snapshots remain available until you explicitly retire them.

cpcp has not received an independent security audit. Do not use it as the only copy of important data. Keep an independent backup, preferably on another device, and perform restoration drills.

## 2. The few concepts worth knowing

- **Repository:** The backup destination. It contains encrypted file pieces, encrypted snapshot descriptions, recovery state, and the configuration needed to unlock them.
- **Snapshot:** A description of the selected directory trees at one backup attempt. Snapshots have numeric generations such as `1`, `2`, and `3`. A snapshot is marked `complete` or `partial`; complete means complete under the documented selection policy, not that every special file or metadata feature was captured.
- **Root:** One source directory supplied to `backup add`. If you back up `Documents` and `Pictures` together, the snapshot has two roots. Each root has an index and a destination label shown by `snapshot show`.
- **Chunk:** A fixed-size piece of a file. Identical plaintext chunks are stored only once per repository, even when they occur in different files or snapshots. Compression happens before encryption and does not change deduplication identity. Empty files and directories need no content chunk.
- **Session and journal:** An interrupted backup is a session. Its encrypted journal records enough progress to resume safely without treating the journal as proof that repository data is currently healthy.
- **Generation selectors:** `latest` means the newest active snapshot, including a partial one. `latest-complete` explicitly selects the newest complete snapshot. cpcp never silently substitutes an older snapshot after encountering damage.

You do not need to edit repository files directly. Use cpcp commands; manual changes to chunks, snapshots, sessions, or configuration can make the repository unusable.

## 3. Passwords and repository location

Never supply a password as a command-line argument. cpcp supports hidden interactive input, a protected password file, and an inherited file descriptor for automation.

For interactive use, omitting password options causes cpcp to prompt without echoing:

```bash
cpcp repo init /mnt/backup/cpcp
```

For repeated commands or scripts, create a file containing one nonempty password line and restrict its permissions. On POSIX, cpcp rejects a password file accessible by group or other users:

```text
/path/to/password-file: one secret line, followed by an optional newline
POSIX permissions: owner read/write only (0600)
```

Set convenient defaults in your shell environment:

```bash
export CPCP_REPO=/mnt/backup/cpcp
export CPCP_PASSWORD_FILE=/path/to/password-file
```

Command-line `--repo` and `--password-file` values override these environment defaults. `CPCP_PASSWORD_FILE` contains a path, not the password itself. Password and recovery-key files remain sensitive; anyone who obtains repository configuration can attempt offline password guessing.

Examples below assume `cpcp` is on `PATH`. When running from a build tree, replace `cpcp` with the actual executable path, such as `build/dev/cpcp` or `build/release/cpcp`.

## 4. Your first backup

### Step 1: Choose source and destination

Use a repository on a separate physical device where possible. The source roots must be directories. To back up one file, select its parent directory and later restore only that file.

Do not place the repository inside a source tree. cpcp automatically excludes its canonical repository path during traversal and rejects the repository itself as a source root, but a separate destination is easier to reason about.

Keep source data as stable as practical. cpcp detects many opened-file metadata changes, but it cannot produce an application-consistent backup of a live database or virtual machine without application quiescence or an operating-system snapshot. Image a failing source disk with a recovery-oriented tool before repeatedly reading it.

### Step 2: Initialize the repository

The target must be new or empty:

```bash
cpcp repo init /mnt/backup/cpcp
```

Initialization performs a small temporary-file filesystem probe and creates two authenticated configuration replicas. Defaults are an 8 MiB chunk size and Argon2id with 64 MiB memory and three iterations. If the target filesystem cannot perform required write, flush, publication, or directory-synchronization operations, initialization fails instead of silently downgrading.

The optional read-only capability report is:

```bash
cpcp repo probe /mnt/backup --json
```

### Step 3: Export an emergency header

Store an authenticated configuration copy on independent media. The output file must not already exist:

```bash
cpcp repo export-header /mnt/other-media/cpcp-header.json
```

The header does not eliminate the need for the password, and it does not protect against loss of the entire repository. Protect it like repository configuration because it enables offline password guessing.

### Step 4: Preview and run the backup

A backup dry-run reads selected sources and checks existing objects, but creates no chunks, journals, sessions, or snapshots:

```bash
cpcp backup add "$HOME/Documents" --dry-run
```

Create the first snapshot:

```bash
cpcp backup add "$HOME/Documents" --tag initial
```

A typical result is:

```text
Published snapshot 1 with 42 files and 137 new chunks
```

The number of chunks is not the number of files: large files have many chunks, duplicate content shares chunks, and empty files have none.

### Step 5: Prove that restoration works

Restore into a new destination and compare the result:

```bash
cpcp snapshot restore latest-complete --to /mnt/restore-test
cpcp backup check /mnt/restore-test/Documents \
  --root index:0 --content --verify-repo --changes-only
```

The second command explicitly maps the restored `Documents` directory to snapshot root 0. Its meaning and exit codes are explained below.

## 5. Everyday backups after files change

Run the same command again after adding, editing, renaming, or deleting files:

```bash
cpcp backup add "$HOME/Documents"
```

This creates another snapshot of that root. New content is chunked and encrypted; unchanged source files may reuse descriptors after metadata checks. Identical content across files, roots, and snapshots is deduplicated within the repository. If nothing changed, the new snapshot normally reports zero new chunks, but it still creates new snapshot metadata.

Important scope rules:

- Each snapshot contains exactly the roots supplied in that invocation. To maintain one combined latest view of `Documents` and `Pictures`, supply both every time.
- A snapshot made from a different root does not erase older snapshots of `Documents`; it simply describes a different selection.
- Deleted source files are absent from the new snapshot but remain recoverable from older snapshots until retention and garbage collection remove them.
- Incremental source reuse is an optimization, not a fresh content comparison. Use `--full-source-read` when you deliberately want every source byte reread. Repository revalidation is a separate operation.

To combine roots:

```bash
cpcp backup add "$HOME/Documents" "$HOME/Pictures" --tag weekly
```

### Exclusions and special entries

Repeat `--exclude` for root-relative globs. `*` may cross directory separators, and `?` matches one byte:

```bash
cpcp backup add "$HOME/Documents" --exclude '*.tmp' --exclude 'cache/*'
```

Regular files, directories, and symbolic links are captured. Symbolic links are stored as links without reading their targets. FIFOs, sockets, device nodes, unsupported reparse points, non-UTF-8 names, and offline content requiring recall are policy-skipped by default. Traversal stays on each root's filesystem unless `--cross-file-systems` is supplied.

Use `--unsupported=fail` when an unsupported entry should prevent a complete result. `--allow-partial` explicitly permits a partial snapshot containing an authenticated failure report; publishing it still produces partial-result exit code 3. Ordinary backups normally need neither option.

### Compression

The default is zstd level 22 in `auto` mode, prioritizing smaller storage over speed and memory use. A compressed representation is stored only when it is smaller than the original chunk.

```bash
# Faster backups with a lower level
cpcp backup add "$HOME/Documents" --compression-level=3

# Do not attempt content compression
cpcp backup add "$HOME/Documents" --compression=off

# First matching root-relative regular-expression rule wins
cpcp backup add "$HOME/Documents" --compression-level=3 \
  --compression-rule '\.(zip|rar|7z|mp4)$=off' \
  --compression-rule '\.txt$=22'
```

Changing compression settings does not change plaintext content identity or force healthy existing objects to be rewritten. Restoration reads each object's authenticated encoding and does not need the original compression option.

## 6. Listing and searching snapshots

```bash
cpcp snapshot list
cpcp snapshot show 3
cpcp snapshot ls 3 --root index:0
cpcp snapshot find 3 '*report*' --type file
cpcp snapshot find latest '*invoice*' --root label:Documents
```

`snapshot list` authenticates summary sidecars and checks main-stream existence and length; it is not a full manifest or chunk verification. `show` displays status, roots, policy, and statistics. `ls` and `find` authenticate the complete selected manifest before emitting entries.

`find` uses a glob against the complete root-relative path, not a regular expression. `*` crosses directory separators. Use `--type file`, `directory`, or `symlink` to narrow results.

Compare two snapshots:

```bash
cpcp snapshot diff 2 3
```

Differences produce exit code 3. The report distinguishes added, missing, type-changed, changed, and unchanged entries, including content-identity and supported metadata reasons.

Show storage accounting:

```bash
cpcp repo stats
```

Logical bytes describe bytes referenced by active snapshots, not a unique-data total. Stored bytes and allocated bytes answer different questions; allocated-byte accounting is platform-specific and is only a lower-bound approximation on Windows.

## 7. Checking sources and repository health

These commands answer different questions.

### Compare a source tree with one snapshot

```bash
cpcp backup check "$HOME/Documents" --changes-only
```

The default metadata mode compares type, size, modification time, recorded permission mode, and selected native attributes. It does not establish file content, ownership, xattrs, or current repository health.

Read source content and compare content identities:

```bash
cpcp backup check "$HOME/Documents" --content --changes-only
```

Additionally validate repository chunks:

```bash
cpcp backup check "$HOME/Documents" --content --verify-repo --changes-only
```

The current `--verify-repo` implementation validates every chunk referenced by the selected snapshot before scanning the source, which is stronger and potentially more expensive than checking only matched files.

`--changes-only` suppresses `metadata-match`, `content-match`, and `verified` lines. It does not skip the comparison or change summary counts and exit status. Added, missing, changed, unreadable, unsupported, and policy-skipped entries remain visible.

By default, the source path is matched to the snapshot's original absolute root. For a restored or relocated tree, select the root explicitly:

```bash
cpcp backup check /mnt/restore-test/Documents --root index:0 --content
```

Use `--path sub/report.txt` to narrow a check to one root-relative path. Use `--snapshot 2` or `--snapshot latest-complete` to select history explicitly.

### Verify repository objects

```bash
cpcp repo verify
cpcp repo verify --deep
```

Default verification checks configuration redundancy, active snapshot summaries, complete authenticated main manifests, lineage consistency, and referenced-chunk presence, type, and exact stored length. `--deep` additionally decrypts and validates every distinct chunk reachable from active snapshots during that invocation.

Verification never repairs, quarantines, or deletes damaged objects implicitly. A successful check describes storage only while the command runs; periodic verification and actual restore drills remain necessary.

## 8. Restoring files

### Restore a complete snapshot

Use a new destination:

```bash
cpcp snapshot restore latest-complete --to /mnt/restored
```

For a source root labeled `Documents`, a snapshot path `Reports/a.txt` is written as:

```text
/mnt/restored/Documents/Reports/a.txt
```

Original absolute source paths are metadata, not restore destinations. Use `snapshot show` to find root indices and labels.

### Restore selected files

Repeat `--path` with exact root-relative paths:

```bash
cpcp snapshot restore 3 --root index:0 \
  --path Reports/a.txt --path Notes/todo.txt \
  --to /mnt/selected-restore
```

A root selector is required with `--path` in a multi-root snapshot. `index:0` and `label:Documents` are unambiguous even when a label contains only digits. Every requested path must exist, and a missing path fails before destination creation.

`--path` is an exact entry selection, not a recursive directory selection. Use `snapshot ls` or `snapshot find` to discover file paths. A full restore is the simplest way to restore an entire tree.

`--strip-root` omits the root-label directory when the selected mapping is collision-free:

```bash
cpcp snapshot restore 3 --root index:0 --path Reports/a.txt \
  --strip-root --to /mnt/selected-restore
```

### Plan, overwrite, and partial snapshots

Validate the complete manifest and destination plan without creating destination files or applying metadata:

```bash
cpcp snapshot restore latest-complete --to /mnt/restored --dry-run
```

Dry-run includes internal name-collision and existing-leaf checks, but does not deeply read every selected chunk. The final no-replace operation still protects against a race after planning.

By default, restore refuses to overwrite existing files or links. Replacing them requires both options:

```bash
cpcp snapshot restore 3 --to /mnt/restored --overwrite --yes
```

Prefer a new destination for disaster recovery. A directory-tree restore is not one atomic transaction; an error can leave a partially restored tree, which cpcp reports rather than pretending to roll back.

`latest` may select a partial snapshot. Restore refuses it unless `--allow-partial` is explicit:

```bash
cpcp snapshot restore latest --to /mnt/restored-partial --allow-partial
```

There is no implicit fallback to an older complete snapshot. Select `latest-complete` yourself when that is what you want.

### Metadata and cross-platform names

cpcp restores supported modification times and permission modes by default. Selected Windows creation-time and native attributes are handled where supported. POSIX ownership is recorded for regular files but not applied by default. POSIX xattrs are captured within documented bounds but restored only with `--restore-xattrs`.

```bash
cpcp snapshot restore 3 --to /mnt/restored \
  --restore-xattrs --restore-ownership
```

setuid and setgid bits are stripped by default with a warning. `--restore-privileged-bits` opts into restoring them and should be used only for a trusted snapshot in a controlled environment. `--strict-metadata` upgrades metadata restoration warnings to a partial failure. Metadata support is deliberately not universal: comprehensive ACLs, Windows alternate streams, macOS resource forks, hard-link topology, and sparse layout are not promised.

When a target platform cannot represent names safely, `--sanitize-names` deterministically escapes affected components and writes an NDJSON map:

```bash
cpcp snapshot restore 3 --to /mnt/restored --sanitize-names
```

The default map is `cpcp-name-map.ndjson` under the destination. No silent lossy rename or overwrite is performed.

## 9. Interrupted backups

List unfinished sessions:

```bash
cpcp backup status
```

Resume the intended session ID:

```bash
cpcp backup resume <session-id>
```

Previously published chunks remain reusable. Resume re-establishes source identity and obtains current or policy-approved repository evidence; it does not trust the journal as current health proof.

If source files changed and cpcp asks for a fresh read:

```bash
cpcp backup resume <session-id> --restart-files
```

If a source mount point changed, use the root UUID shown by `backup status`:

```bash
cpcp backup resume <session-id> \
  --remap-root <root-uuid>=/media/reconnected/Documents
```

If cpcp reports that an already reserved main snapshot conflicts with changed recovered records, do not try to force publication. Discard that session and start a new backup:

```bash
cpcp backup discard <session-id> --yes
cpcp backup add "$HOME/Documents"
```

Discard removes session journals and owned spool state, not existing published snapshots. A blocking kernel read, write, or flush can delay Ctrl-C indefinitely; the current backend does not promise timeout or cancellation of an uninterruptible operation.

## 10. Retention and space reclamation

Nothing runs in the background. Retention, quarantine expiry, and garbage collection are separate explicit operations.

Preview a retention policy:

```bash
cpcp repo prune --keep-last 10 --keep-daily 7 \
  --keep-weekly 4 --keep-monthly 6 --dry-run
```

Apply it after reviewing the generations:

```bash
cpcp repo prune --keep-last 10 --keep-daily 7 \
  --keep-weekly 4 --keep-monthly 6 --yes
```

Rules form a union. Calendar buckets use UTC days, Monday-based UTC weeks, and UTC months. The newest active snapshot and newest complete snapshot are always protected, even when a count is zero. Incomplete sessions block pruning.

Pruning retires snapshot descriptions into trash; it does not immediately delete chunks. Authenticated transition records in quarantine must age out or be resolved before GC. The default grace period is 86,400 seconds for both quarantine expiry and trash expiry:

```bash
cpcp repo purge-quarantine --dry-run
cpcp repo purge-quarantine --yes
cpcp repo gc --dry-run
cpcp repo gc --yes
```

Quarantine must be empty and all active manifests readable before GC. GC moves unreachable chunks to trash and deletes only previously expired trash. Grace starts when an object enters quarantine or trash, not at its original modification time. Use `--grace-seconds 0` only when you deliberately accept immediate deletion of every eligible object in that area.

To retire one snapshot instead of a policy:

```bash
cpcp snapshot forget 2 --dry-run
cpcp snapshot forget 2 --yes
```

Keep a separate recovery copy before destructive maintenance. cpcp cannot protect against an operator, attacker, or device deleting the only copy.

## 11. Password and recovery-key maintenance

Replace the password slot used for authentication:

```bash
cpcp repo passwd
```

This preserves the repository master key and other slots. It does not revoke an old password found in an old configuration copy. Compromise of the master key or old configuration requires a new repository with new keys and re-encryption.

Create and store an offline recovery key:

```bash
cpcp repo key add-recovery-key --show-key
cpcp repo key list
```

The 64-character hexadecimal recovery key is displayed only when explicitly requested. Store it offline and test it. A protected file containing that value can be supplied through `--password-file` when recovery is necessary.

For routine repository copies or storage replacement, run deep verification and then explicitly invalidate old validation evidence:

```bash
cpcp repo verify --deep
cpcp repo rotate-epoch
```

An epoch is not a device serial number or rollback-protection anchor. Copying a repository does not rotate it automatically.

## 12. Read-only recovery and the independent recoverer

On read-only media, normal shared locking may be impossible. After excluding all writers and maintenance yourself, use:

```bash
cpcp snapshot restore latest-complete \
  --repo-read-only --to /mnt/restored
```

This emits a warning because lockless reading cannot exclude concurrent writers or GC by itself.

The independent Python recoverer reads repository format v1 without invoking the C++ reader. Install its locked Python dependencies and run:

```bash
python3 -m pip install -r tools/requirements.txt
python3 tools/reference-recoverer/cpcp_recover.py \
  --repo /mnt/backup/cpcp --to /mnt/independent-restore \
  --password-file /path/to/password-file
```

Use `--generation N` for a specific snapshot and `--allow-partial` for an explicitly approved partial snapshot. It verifies and restores regular files, directories, symbolic links, and baseline mode/mtime metadata. It does not apply extended metadata or replace normal repository management. Python also has weaker secret-memory and zeroization control than the C++ implementation.

## 13. Automation and exit codes

Use `--json` for one bounded result document and `--ndjson` for streaming check, browse, find, or diff results. The bounded JSON entry interfaces reject more than 4096 entries with guidance to use NDJSON. NDJSON consumers must require the final summary and successful process status rather than accepting an interrupted prefix.

Large integers such as byte counts and timestamp seconds are canonical decimal strings in public JSON/NDJSON fields. stdout contains results; diagnostics, warnings, errors, and terminal progress use stderr. Progress is automatically limited to a TTY and is disabled by `--quiet`, CI, redirection, and structured output.

| Exit code | Meaning |
| ---: | --- |
| 0 | The requested operation completed at its stated scope |
| 1 | General runtime, I/O, lock, conflict, or unsupported-operation failure |
| 2 | Command usage or option error |
| 3 | Reportable partial result, source difference, strict-metadata failure, degraded configuration redundancy, or disposable-cache update failure |
| 4 | Repository payload, chunk, snapshot, reference, or semantic integrity failure |
| 5 | Password, recovery-key, key-slot, or configuration authentication failure |
| 130 | User interruption |

Always inspect both the exit code and the reported verification scope. A metadata match is not a content check, a content match is not a repository check, and a summary listing is not a deep verification.

## 14. A small routine that is safe to repeat

```bash
# Preview the current source selection.
cpcp backup add "$HOME/Documents" --dry-run

# Create a new deduplicated snapshot.
cpcp backup add "$HOME/Documents"

# Show only meaningful source differences and validate the selected snapshot's chunks.
cpcp backup check "$HOME/Documents" \
  --content --verify-repo --changes-only

# Periodically verify all active snapshot manifests and all reachable chunks.
cpcp repo verify --deep

# Periodically restore into a separate, new destination.
cpcp snapshot restore latest-complete --to /mnt/restore-drill
```

Keep independent backup media, protect passwords and recovery keys, retain exported headers, and read `PLATFORM_DURABILITY.md` before relying on a particular filesystem or removable device. Software tests and forced process-termination tests do not establish real-device power-loss or USB-disconnect durability.
