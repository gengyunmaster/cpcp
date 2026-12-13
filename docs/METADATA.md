# cpcp Entry Types and Extended Metadata

> Status: Implemented symbolic links, opt-in ownership restoration, bounded POSIX extended attributes, and selected Windows native metadata

## 1. Symbolic links

Record type 10 uses schema `cpcp.symlink.v1` and contains `root`, `path`, `target`, normalized `mtime`, and `mode`. Journal record type 12 carries the same payload. Selection policy field `symlinks` defaults to false for older snapshots and is true for new writers.

Backup never follows a symlink or opens its target. It stores the target exactly as a portable string and calculates a keyed target identity using HMAC-SHA-256 with K_id over `"cpcp.symlink.v1" || target_bytes`. This identity supports source checks and snapshot diffs without reading target contents. Non-UTF-8 targets are explicitly policy-skipped.

Restore creates a temporary symlink, applies supported no-follow timestamps, and publishes with no-replace or the explicitly approved overwrite policy. POSIX uses `utimensat(AT_SYMLINK_NOFOLLOW)`. Windows symlink timestamp restoration is not claimed. No privileged-bit or ownership operation is applied implicitly to a link.

## 2. Ownership

Record type 11 uses schema `cpcp.ownership.v1` and contains `root`, `path`, decimal-string `uid` and `gid`, plus the authenticated file `mode`. Regular-file ownership comes from the opened source handle on POSIX. Windows does not synthesize POSIX ownership.

The file-completion journal payload includes optional ownership, and parent descriptor spools retain ownership for incremental backups. File metadata remains associated after its file-end record, while the spool closes before a directory, symbolic-link, root, or policy record; this prevents a following directory's attributes from contaminating the preceding file. Resume and incremental reuse therefore preserve both content and entry-scoped metadata independently of filesystem traversal order.

Restore ignores ownership records by default. `--restore-ownership` opts into `lchown` on POSIX; unsupported or failed ownership restoration is a metadata warning, upgraded by `--strict-metadata`. No ownership operation follows a symlink.

## 3. Privileged bits

setuid and setgid are stripped by default, with one explicit warning per affected file. `--strict-metadata` turns this downgrade into a partial failure. `--restore-privileged-bits` opts into restoring them. If ownership restoration is also requested, the authenticated mode is reapplied after `lchown`, because ownership changes may clear these bits.

## 4. Windows native metadata

Regular-file and directory records may contain an optional `native` object with `attributes` and a normalized `created_at` timestamp. The attribute whitelist is `READONLY`, `HIDDEN`, `SYSTEM`, `ARCHIVE`, and `NOT_CONTENT_INDEXED`; reparse, offline, compressed, encrypted, and other platform-specific flags are not included in this generic guarantee. Creation time is read from the native Windows metadata and restored with `SetFileTime` before attributes are applied. Existing non-whitelisted attributes are preserved when restoring onto a file that already has them.

Native restoration failures or unsupported cross-platform mappings produce metadata warnings, upgraded by `--strict-metadata`. This support does not imply preservation of Windows ACLs, alternate data streams, EFS encryption state, or every filesystem-specific attribute.

## 5. POSIX extended attributes

Regular files and directories are enumerated with the native Linux and macOS extended-attribute APIs. Record type 12 uses schema `cpcp.xattr.v1` and contains `root`, `path`, and hexadecimal `name` and `value`, so non-UTF-8 names and binary values are not lossy. Each entry is bounded to 64 attributes, names to 255 bytes, values to 256 KiB, and the name list to 1 MiB; all records also respect the normal 1 MiB frame limit.

Capture failures, oversized values, and changing attributes produce visible `cpcp.metadata-warning.v1` records (type 13) and increment authenticated `metadata_warnings` statistics. Attributes are canonically ordered by name. Incremental reuse compares the complete bounded attribute report and POSIX ownership with the parent, so an xattr-only or ownership-only change forces fresh metadata capture even when content, size, and modification time are unchanged. Xattrs are not collected from symbolic links, because following a link merely to inspect metadata is not acceptable.

Restore ignores xattrs by default. `--restore-xattrs` explicitly applies them where the target platform permits. Unsupported or failed writes produce warnings and follow `--strict-metadata`. The reference recoverer remains a baseline-content tool and does not claim to apply xattrs. ACLs, alternate data streams, resource forks, hard-link topology, and sparse layout remain outside this support; no document should claim that cpcp preserves all metadata.
