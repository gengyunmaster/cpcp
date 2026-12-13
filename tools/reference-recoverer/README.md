# Independent Reference Recoverer

`cpcp_recover.py` is a read-only Python implementation of the cpcp repository reader. It does not link to or invoke the C++ implementation.

## Usage

```bash
python3 tools/reference-recoverer/cpcp_recover.py \
  --repo /path/to/repository \
  --to /path/to/restore-destination \
  --password-file /path/to/password-file
```

Use `--generation N` to select a specific snapshot instead of the latest one. A partial snapshot additionally requires `--allow-partial`; the recoverer never silently falls back to an older snapshot.

The recoverer:

- unlocks Argon2id password slots and validates configuration authentication;
- validates configuration-replica identity and revision consistency, snapshot summaries, known record types, safe paths, selection statistics, full secretstream manifests, file identities, and bounded chunk envelopes before writing output;
- decrypts chunks with XChaCha20-Poly1305 and verifies every chunk ID;
- reconstructs regular files and baseline mode and mtime metadata;
- reads newer native and extended-attribute records without applying them; this is not a complete platform-metadata restoration tool;
- never modifies the repository, resumes sessions, updates caches, or performs garbage collection.

Passwords and master keys are handled by Python and its libsodium bindings. Python does not provide the C++ implementation's explicit move-only ownership and guaranteed zeroization guarantees. Use a protected password file and an appropriate recovery environment. An incorrect password returns 5; repository or snapshot integrity failures return 4; usage errors return 2; other runtime failures return 1.

The implementation is a format review and disaster-recovery aid, not an independent security audit. Two implementations by the same author can share specification misunderstandings, so cross-implementation vectors alone do not establish correctness or security.

Regular files are reconstructed in uniquely named temporary files and published only after complete chunk, file-identity, flush, and metadata processing succeeds. No-replace publication uses a hard link to the completed temporary file and therefore requires destination filesystem support; failure is reported rather than falling back to overwriting rename. Existing symbolic links, non-directories, and Windows reparse points in destination paths are rejected. As with the C++ implementation, a destination concurrently modified by an untrusted process requires an externally controlled, newly created restore environment.
