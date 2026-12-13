#!/usr/bin/env python3

import argparse
import hashlib
import hmac
import json
import os
import stat
import struct
import sys
import tempfile
from pathlib import Path

from nacl.bindings import (
    crypto_aead_xchacha20poly1305_ietf_decrypt,
    crypto_secretstream_xchacha20poly1305_TAG_FINAL,
    crypto_secretstream_xchacha20poly1305_TAG_MESSAGE,
    crypto_secretstream_xchacha20poly1305_init_pull,
    crypto_secretstream_xchacha20poly1305_pull,
    crypto_secretstream_xchacha20poly1305_state,
)
from nacl.pwhash import argon2id
import zstandard as zstd


class RecoverError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def integrity(message):
    raise RecoverError(4, message)


def u32(value):
    return struct.pack("<I", value)


def u64(value):
    return struct.pack("<Q", value)


def text(value):
    encoded = value.encode("utf-8")
    return u32(len(encoded)) + encoded


def blob(value):
    return u32(len(value)) + value


def kdf(master, purpose):
    contexts = {
        "chunk": b"chunk001",
        "snapshot": b"snap0001",
        "journal": b"jrnl0001",
        "id": b"idkey001",
        "config": b"conf0001",
        "cache": b"cach0001",
    }
    salt = u64(1) + bytes(8)
    personal = contexts[purpose] + bytes(8)
    return hashlib.blake2b(
        b"",
        key=master,
        salt=salt,
        person=personal,
        digest_size=32,
    ).digest()


def hmac_sha256(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def xchacha_decrypt(key, nonce, aad, ciphertext):
    try:
        return crypto_aead_xchacha20poly1305_ietf_decrypt(
            ciphertext,
            aad,
            nonce,
            key,
        )
    except Exception as error:
        raise RecoverError(4, "AEAD authentication failed") from error


def parse_json(data, max_bytes=1024 * 1024):
    if len(data) > max_bytes:
        integrity("JSON value exceeds the size limit")

    def reject_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                integrity("duplicate JSON key")
            result[key] = value
        return result

    def reject_constant(value):
        integrity("non-finite JSON number")

    try:
        value = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except RecoverError:
        raise
    except Exception as error:
        integrity(f"invalid JSON: {error}")
    stack = [(value, 0)]
    while stack:
        current, parent_depth = stack.pop()
        if isinstance(current, (dict, list)):
            depth = parent_depth + 1
            if depth > 16:
                integrity("JSON nesting exceeds the limit")
            if isinstance(current, dict):
                for key, child in current.items():
                    if len(key.encode("utf-8")) > 4096:
                        integrity("JSON key exceeds the limit")
                    if isinstance(child, str) and len(child.encode("utf-8")) > 4096:
                        integrity("JSON string exceeds the limit")
                    stack.append((child, depth))
            else:
                for child in current:
                    if isinstance(child, str) and len(child.encode("utf-8")) > 4096:
                        integrity("JSON string exceeds the limit")
                    stack.append((child, depth))
    return value


def read_exact(stream, length):
    data = stream.read(length)
    if len(data) != length:
        integrity("unexpected end of file")
    return data


def config_wrap_aad(config, slot):
    parameters = slot.get("kdf", config["kdf"])
    return (
        b"cpcp.master-key.v1"
        + bytes.fromhex(config["repository_uuid"])
        + u32(config["format_version"])
        + text(slot["id"])
        + text(slot["type"])
        + b"argon2id"
        + u64(int(parameters["memory_kib"]))
        + u64(int(parameters["iterations"]))
        + bytes.fromhex(slot["salt"])
    )


def config_auth_bytes(config):
    if "key_slots" not in config.get("feature_versions", {}):
        slot = config["key_slots"][0]
        wrapped = slot["wrapped_mk"]
        return (
            b"cpcp.config.v1"
            + u32(config["format_version"])
            + u64(int(config["revision"]))
            + bytes.fromhex(config["repository_uuid"])
            + bytes.fromhex(config["storage_epoch"])
            + u64(int(config["created_at"]["seconds"]))
            + u32(config["created_at"]["nanoseconds"])
            + u32(config["chunk_size"])
            + text(config["cipher_suite"])
            + text(config["hash_algorithm"])
            + b"argon2id"
            + u64(int(config["kdf"]["memory_kib"]))
            + u64(int(config["kdf"]["iterations"]))
            + text(slot["id"])
            + text(slot["type"])
            + bytes.fromhex(slot["salt"])
            + bytes.fromhex(wrapped["nonce"])
            + blob(bytes.fromhex(wrapped["ciphertext"]))
        )
    output = (
        b"cpcp.config.v2"
        + u32(config["format_version"])
        + u64(int(config["revision"]))
        + bytes.fromhex(config["repository_uuid"])
        + bytes.fromhex(config["storage_epoch"])
        + u64(int(config["created_at"]["seconds"]))
        + u32(config["created_at"]["nanoseconds"])
        + u32(config["chunk_size"])
        + text(config["cipher_suite"])
        + text(config["hash_algorithm"])
        + u64(len(config["feature_versions"]))
    )
    for name, version in sorted(config["feature_versions"].items()):
        output += text(name) + u64(int(version))
    output += u64(len(config["key_slots"]))
    for slot in config["key_slots"]:
        parameters = slot.get("kdf", config["kdf"])
        output += (
            text(slot["id"])
            + text(slot["type"])
            + b"argon2id"
            + u64(int(parameters["memory_kib"]))
            + u64(int(parameters["iterations"]))
            + bytes.fromhex(slot["salt"])
            + bytes.fromhex(slot["wrapped_mk"]["nonce"])
            + blob(bytes.fromhex(slot["wrapped_mk"]["ciphertext"]))
        )
    return output


def unlock_config(config, password):
    slots = config.get("key_slots")
    if config.get("magic") != "CPCP" or not isinstance(slots, list) or not 1 <= len(slots) <= 64:
        raise RecoverError(5, "invalid repository configuration")
    for slot in slots:
        if slot["type"] not in ("password", "recovery"):
            continue
        secret = password
        if slot["type"] == "recovery" and len(password) == 64:
            try:
                secret = bytes.fromhex(password.decode("ascii"))
            except (ValueError, UnicodeDecodeError):
                continue
        parameters = slot.get("kdf", config["kdf"])
        memory_kib = int(parameters["memory_kib"])
        iterations = int(parameters["iterations"])
        if not 1024 <= memory_kib <= 1024 * 1024 or not 1 <= iterations <= 100:
            continue
        try:
            kek = argon2id.kdf(
                32,
                secret,
                bytes.fromhex(slot["salt"]),
                opslimit=iterations,
                memlimit=memory_kib * 1024,
            )
            master = xchacha_decrypt(
                kek,
                bytes.fromhex(slot["wrapped_mk"]["nonce"]),
                config_wrap_aad(config, slot),
                bytes.fromhex(slot["wrapped_mk"]["ciphertext"]),
            )
            if len(master) != 32:
                continue
            expected = hmac_sha256(kdf(master, "config"), config_auth_bytes(config))
            if hmac.compare_digest(expected, bytes.fromhex(config["authentication_tag"])):
                return master
        except RecoverError:
            continue
    raise RecoverError(5, "password, recovery key, or key-slot authentication failed")


def load_config(repository, password):
    candidates = []
    for name in ("cpcp.config.json", "cpcp.config.backup.json"):
        path = repository / name
        if not path.exists():
            continue
        try:
            config = parse_json(path.read_bytes(), max_bytes=128 * 1024)
            master = unlock_config(config, password)
            candidates.append((config, master))
        except RecoverError:
            continue
    if not candidates:
        raise RecoverError(5, "no configuration replica could be unlocked")
    reference = candidates[0][0]
    reference_master = candidates[0][1]
    for config, master in candidates[1:]:
        if (config["repository_uuid"] != reference["repository_uuid"]
                or config["format_version"] != reference["format_version"]
                or config["chunk_size"] != reference["chunk_size"]
                or config["created_at"] != reference["created_at"]
                or not hmac.compare_digest(master, reference_master)):
            integrity("configuration replicas describe different repositories")
        if config["revision"] == reference["revision"] and config != reference:
            integrity("configuration replicas diverge at one revision")
    candidates.sort(key=lambda item: int(item[0]["revision"]), reverse=True)
    config, master = candidates[0]
    degraded = len(candidates) != 2 or candidates[0][0]["revision"] != candidates[1][0]["revision"]
    return config, master, degraded


def summary_aad(context):
    return (
        b"cpcp.summary.v1"
        + context["repository_uuid"]
        + context["storage_epoch"]
        + context["snapshot_uuid"]
        + context["lineage_uuid"]
        + u64(context["generation"])
    )


def context_from_json(document):
    return {
        "repository_uuid": bytes.fromhex(document["repository_uuid"]),
        "storage_epoch": bytes.fromhex(document["storage_epoch"]),
        "snapshot_uuid": bytes.fromhex(document["snapshot_uuid"]),
        "lineage_uuid": bytes.fromhex(document["lineage_uuid"]),
        "generation": int(document["generation"]),
        "session_uuid": bytes.fromhex(document["session_uuid"]),
    }


def read_summary(repository, snapshot_key, repository_uuid):
    summaries = []
    generations = set()
    snapshot_ids = set()
    for path in (repository / "snapshots").glob("*.summary"):
        if path.is_symlink() or not path.is_file():
            integrity("snapshot summary is not a regular non-symlink file")
        with path.open("rb") as stream:
            if read_exact(stream, 4) != b"CPSM":
                integrity("invalid summary magic")
            version = read_exact(stream, 4)
            if version != b"\x01\x00\x00\x00":
                integrity("unsupported summary version")
            context = {
                "repository_uuid": read_exact(stream, 16),
                "storage_epoch": read_exact(stream, 16),
                "snapshot_uuid": read_exact(stream, 16),
                "lineage_uuid": read_exact(stream, 16),
                "generation": struct.unpack("<Q", read_exact(stream, 8))[0],
                "session_uuid": read_exact(stream, 16),
            }
            nonce = read_exact(stream, 24)
            length = struct.unpack("<I", read_exact(stream, 4))[0]
            if length > 1024 * 1024:
                integrity("summary exceeds the size limit")
            ciphertext = read_exact(stream, length)
            if stream.read(1):
                integrity("summary has trailing data")
            document = parse_json(
                xchacha_decrypt(snapshot_key, nonce, summary_aad(context), ciphertext)
            )
            if document.get("schema") != "cpcp.snapshot-summary.v1":
                integrity("unsupported summary schema")
            if context_from_json(document) != context:
                integrity("summary header and payload context mismatch")
            if context["repository_uuid"] != repository_uuid:
                integrity("snapshot belongs to another repository")
            expected_name = f"{context['generation']:016d}-{context['snapshot_uuid'].hex()}.summary"
            if path.name != expected_name:
                integrity("snapshot filename does not match its authenticated context")
            if context["generation"] in generations or context["snapshot_uuid"] in snapshot_ids:
                integrity("duplicate active snapshot generation or UUID")
            generations.add(context["generation"])
            snapshot_ids.add(context["snapshot_uuid"])
            main = path.with_suffix(".snap")
            if main.is_symlink() or not main.is_file() or main.stat().st_size != int(document["main"]["stored_length"]):
                integrity("snapshot main metadata mismatch")
            document["path"] = path
            document["main_path"] = main
            summaries.append(document)
    summaries.sort(key=lambda item: int(item["generation"]))
    return summaries


def frame_aad(context, index, record_type):
    return (
        b"cpcp.snapshot.v1"
        + context["repository_uuid"]
        + context["storage_epoch"]
        + context["snapshot_uuid"]
        + context["lineage_uuid"]
        + u64(context["generation"])
        + u64(index)
        + bytes([record_type])
    )


class MainReader:
    def __init__(self, path, key, expected_context=None):
        self.path = path
        self.key = key
        self.file = path.open("rb")
        self.digest = hashlib.sha256()
        self.stored_length = 0
        self.index = 0
        self.done = False
        if read_exact(self.file, 6) != b"CPSN\x01\x00":
            integrity("invalid snapshot magic")
        self.digest.update(b"CPSN\x01\x00")
        self.stored_length += 6
        self.context = self.read_context()
        if expected_context is not None and self.context != expected_context:
            integrity("snapshot outer context mismatch")
        stream_header = read_exact(self.file, 24)
        self.digest.update(stream_header)
        self.stored_length += 24
        self.state = crypto_secretstream_xchacha20poly1305_state()
        crypto_secretstream_xchacha20poly1305_init_pull(
            self.state,
            stream_header,
            key,
        )

    def read_context(self):
        fields = {}
        for name in (
            "repository_uuid",
            "storage_epoch",
            "snapshot_uuid",
            "lineage_uuid",
        ):
            value = read_exact(self.file, 16)
            fields[name] = value
            self.digest.update(value)
            self.stored_length += 16
        fields["generation"] = struct.unpack("<Q", read_exact(self.file, 8))[0]
        self.digest.update(u64(fields["generation"]))
        self.stored_length += 8
        fields["session_uuid"] = read_exact(self.file, 16)
        self.digest.update(fields["session_uuid"])
        self.stored_length += 16
        return fields

    def next(self):
        if self.done:
            return None
        header = read_exact(self.file, 13)
        index, record_type, length = struct.unpack("<QBI", header)
        if record_type not in {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 255}:
            integrity("unknown snapshot record type")
        if length < 17 or length > 1024 * 1024 + 17:
            integrity("snapshot frame exceeds the size limit")
        if index != self.index:
            integrity("snapshot frame sequence mismatch")
        ciphertext = read_exact(self.file, length)
        aad = frame_aad(self.context, index, record_type)
        try:
            plaintext, tag = crypto_secretstream_xchacha20poly1305_pull(
                self.state,
                ciphertext,
                aad,
            )
        except Exception as error:
            raise RecoverError(4, "snapshot frame authentication failed") from error
        if record_type == 255 and tag != crypto_secretstream_xchacha20poly1305_TAG_FINAL:
            integrity("final record tag mismatch")
        if record_type != 255 and tag != crypto_secretstream_xchacha20poly1305_TAG_MESSAGE:
            integrity("snapshot record tag mismatch")
        self.digest.update(header)
        self.digest.update(ciphertext)
        self.stored_length += 13 + length
        self.index += 1
        if record_type == 255:
            if self.file.read(1):
                integrity("snapshot has data after FINAL")
            self.done = True
        if plaintext.startswith(b"CPZ1"):
            if record_type != 5:
                integrity("compressed payload has a non-chunk record type")
            if len(plaintext) < 8:
                integrity("truncated compressed record")
            raw_length = struct.unpack("<I", plaintext[4:8])[0]
            if raw_length > 1024 * 1024:
                integrity("compressed record exceeds the size limit")
            try:
                plaintext = zstd.ZstdDecompressor().decompress(
                    plaintext[8:], max_output_size=raw_length
                )
            except zstd.ZstdError as error:
                raise RecoverError(4, "invalid zstd record") from error
            if len(plaintext) != raw_length:
                integrity("decompressed record length mismatch")
        return record_type, plaintext

    def finish(self):
        if not self.done:
            integrity("snapshot is missing FINAL")
        return self.digest.digest(), self.stored_length


class FileIdentity:
    def __init__(self, key, file_length, chunk_count, chunk_size):
        expected = file_length // chunk_size + (file_length % chunk_size != 0)
        if expected != chunk_count:
            integrity("chunk count does not match file length")
        self.key = key
        self.file_length = file_length
        self.chunk_count = chunk_count
        self.chunk_size = chunk_size
        self.next_offset = 0
        self.seen = 0
        self.state = hmac.new(key, digestmod=hashlib.sha256)
        self.state.update(b"cpcp.file.v1" + u64(file_length) + u64(chunk_count))

    def append(self, descriptor):
        chunk_id, plain_length, _, _, _ = descriptor
        if self.seen >= self.chunk_count or self.next_offset > self.file_length:
            integrity("too many chunk descriptors")
        if plain_length == 0 or plain_length > self.chunk_size:
            integrity("invalid chunk length")
        if self.seen + 1 < self.chunk_count and plain_length != self.chunk_size:
            integrity("non-final chunk is not full")
        if plain_length > self.file_length - self.next_offset:
            integrity("chunk exceeds file length")
        self.state.update(chunk_id + u32(plain_length))
        self.next_offset += plain_length
        self.seen += 1

    def finish(self):
        if self.seen != self.chunk_count or self.next_offset != self.file_length:
            integrity("incomplete file continuation")
        return self.state.digest()


def chunk_path(repository, chunk_id):
    value = chunk_id.hex()
    return repository / "chunks" / value[:2] / value[2:4] / value


def read_chunk(repository, repository_uuid, key, id_key, descriptor, chunk_size):
    chunk_id, plain_length, stored_length, format_version, encoding = descriptor
    path = chunk_path(repository, chunk_id)
    if not path.is_file() or path.is_symlink() or path.stat().st_size != stored_length:
        integrity("chunk metadata mismatch")
    with path.open("rb") as stream:
        prefix = read_exact(stream, 8)
        if prefix[:4] != b"CPCK":
            integrity("invalid chunk envelope")
        version, content_encoding = struct.unpack("<HH", prefix[4:])
        if (version not in (1, 2) or version != format_version
                or content_encoding != encoding or encoding > 1
                or plain_length == 0 or plain_length > chunk_size):
            integrity("unsupported or inconsistent chunk envelope")
        if struct.unpack("<Q", read_exact(stream, 8))[0] != plain_length:
            integrity("chunk plaintext length mismatch")
        encoded_length = plain_length
        if version == 2:
            encoded_length = struct.unpack("<Q", read_exact(stream, 8))[0]
        if (encoded_length > chunk_size + chunk_size // 8 + 1024
                or stored_length != (56 if version == 1 else 64) + encoded_length):
            integrity("chunk encoded length mismatch")
        nonce = read_exact(stream, 24)
        ciphertext = read_exact(stream, encoded_length + 16)
        if stream.read(1):
            integrity("chunk has trailing data")
    if version == 1:
        aad = (
            b"cpcp.chunk.object.v1"
            + repository_uuid
            + chunk_id
            + u64(plain_length)
            + b"\x00\x00"
        )
    else:
        aad = (
            b"cpcp.chunk.object.v2"
            + repository_uuid
            + chunk_id
            + u64(plain_length)
            + struct.pack("<H", encoding)
            + u64(encoded_length)
        )
    plaintext = xchacha_decrypt(key, nonce, aad, ciphertext)
    if encoding == 1:
        try:
            plaintext = zstd.ZstdDecompressor().decompress(
                plaintext, max_output_size=plain_length
            )
        except zstd.ZstdError as error:
            raise RecoverError(4, "invalid zstd chunk") from error
        if len(plaintext) != plain_length:
            integrity("decompressed chunk length mismatch")
    elif len(plaintext) != plain_length:
        integrity("uncompressed chunk length mismatch")
    if hmac_sha256(id_key, b"cpcp.chunk.v1" + u64(len(plaintext)) + plaintext) != chunk_id:
        integrity("chunk content ID mismatch")
    return plaintext


def inspect_chunk(repository, descriptor):
    chunk_id, _, stored_length, _, _ = descriptor
    path = chunk_path(repository, chunk_id)
    if not path.is_file() or path.is_symlink() or path.stat().st_size != stored_length:
        integrity("chunk metadata mismatch")


def validate_manifest(summary, snapshot_key, id_key, chunk_key, deep=False):
    roots = summary.get("roots")
    if not isinstance(roots, list) or not 1 <= len(roots) <= 1024:
        integrity("invalid snapshot root collection")
    if len({root["uuid"] for root in roots}) != len(roots) or len({root["label"] for root in roots}) != len(roots):
        integrity("duplicate snapshot root identity")
    if (any(root["index"] != index for index, root in enumerate(roots))
            or any(not safe_label(root["label"]) for root in roots)):
        integrity("invalid snapshot root identity")

    reader = MainReader(summary["main_path"], snapshot_key, context_from_json(summary))
    current = None
    identity = None
    expected_batch = 0
    context_seen = False
    header_seen = False
    root_count = 0
    files = 0
    directories = 0
    symlinks = 0
    logical_bytes = 0
    chunk_references = 0
    policy_skips = 0
    failures = 0
    metadata_warnings = 0
    last_completed = None
    while True:
        record = reader.next()
        if record is None:
            break
        record_type, payload = record
        if record_type == 1:
            context = parse_json(payload)
            if context_seen or header_seen or context.get("schema") != "cpcp.snapshot-context.v1" or context_from_json(context) != reader.context:
                integrity("snapshot context record mismatch")
            context_seen = True
        elif record_type == 2:
            header = parse_json(payload)
            if not context_seen or header_seen or header.get("schema") != "cpcp.snapshot-header.v1":
                integrity("snapshot header order mismatch")
            if (header["created_at"] != summary["created_at"]
                    or header.get("has_parent") != summary.get("has_parent")
                    or header.get("parent_uuid") != summary.get("parent_uuid")
                    or header.get("parent_summary_digest") != summary.get("parent_summary_digest")
                    or header.get("tag") != summary.get("tag")
                    or header.get("selection", {}) != summary.get("selection_policy", {})
                    or header.get("compression") != summary.get("compression")):
                integrity("snapshot header semantics mismatch")
            header_seen = True
        elif record_type == 3:
            root = parse_json(payload)
            if not header_seen or current is not None or root_count >= len(roots):
                integrity("snapshot root order mismatch")
            expected = roots[root_count]
            if (root.get("schema") != "cpcp.root.v1" or root["index"] != expected["index"]
                    or root["uuid"] != expected["uuid"] or root["label"] != expected["label"]
                    or root["path"] != expected["path"]):
                integrity("snapshot root sequence mismatch")
            root_count += 1
        elif record_type == 4:
            if current is not None or not header_seen or root_count != len(roots):
                integrity("nested or misordered file header")
            current = parse_json(payload)
            if (current.get("schema") != "cpcp.file.v1"
                    or current["root"] not in {root["index"] for root in roots}
                    or not safe_relative(current["path"], allow_empty=False)):
                integrity("invalid file header")
            identity = FileIdentity(
                id_key,
                int(current["size"]),
                int(current["chunk_count"]),
                summary["chunk_size"],
            )
            expected_batch = 0
        elif record_type == 5:
            batch = parse_json(payload)
            if current is None or int(batch["file"]) != int(current["sequence"]) or int(batch["batch"]) != expected_batch:
                integrity("chunk batch sequence mismatch")
            expected_batch += 1
            for item in batch["chunks"]:
                descriptor = (
                    bytes.fromhex(item["id"]),
                    item["plain"],
                    int(item["stored"]),
                    item.get("version", 1),
                    item.get("encoding", 0),
                )
                identity.append(descriptor)
                chunk_references += 1
                if deep:
                    read_chunk(summary["repository"], bytes.fromhex(summary["repository_uuid"]), chunk_key, id_key, descriptor, summary["chunk_size"])
                else:
                    inspect_chunk(summary["repository"], descriptor)
        elif record_type == 6:
            end = parse_json(payload)
            if current is None or int(end["file"]) != int(current["sequence"]):
                integrity("file-end sequence mismatch")
            if int(end["chunk_count"]) != int(current["chunk_count"]):
                integrity("file-end chunk count mismatch")
            if end["file_id"] != current["file_id"] or identity.finish().hex() != current["file_id"]:
                integrity("file identity mismatch")
            files += 1
            logical_bytes += int(current["size"])
            last_completed = current
            current = None
            identity = None
        elif record_type in (7, 8):
            entry = parse_json(payload)
            expected_schema = "cpcp.policy-skip.v1" if record_type == 7 else "cpcp.failure.v1"
            if (current is not None or root_count != len(roots)
                    or entry.get("schema") != expected_schema
                    or entry["root"] not in {root["index"] for root in roots}
                    or not safe_relative(entry["path"])):
                integrity("invalid selection record")
            policy_skips += record_type == 7
            failures += record_type == 8
            last_completed = None
        elif record_type == 9:
            directory = parse_json(payload)
            if (current is not None or not header_seen or root_count != len(roots)
                    or directory.get("schema") != "cpcp.directory.v1"
                    or directory["root"] not in {root["index"] for root in roots}
                    or not safe_relative(directory["path"])):
                integrity("invalid directory record")
            directories += 1
            last_completed = None
        elif record_type == 10:
            link = parse_json(payload)
            if (current is not None or not header_seen or root_count != len(roots)
                    or link.get("schema") != "cpcp.symlink.v1"
                    or link["root"] not in {root["index"] for root in roots}
                    or not safe_relative(link["path"], allow_empty=False)
                    or not link["target"] or "\0" in link["target"]):
                integrity("invalid symlink record")
            symlinks += 1
            last_completed = None
        elif record_type == 11:
            ownership = parse_json(payload)
            if (last_completed is None or ownership.get("schema") != "cpcp.ownership.v1"
                    or ownership["root"] != last_completed["root"]
                    or ownership["path"] != last_completed["path"]
                    or ownership["mode"] != last_completed["mode"]):
                integrity("invalid ownership record")
            last_completed = None
        elif record_type == 12:
            attribute = parse_json(payload)
            if (current is not None or attribute.get("schema") != "cpcp.xattr.v1"
                    or attribute["root"] not in {root["index"] for root in roots}
                    or not safe_relative(attribute["path"], allow_empty=False)):
                integrity("invalid extended attribute record")
            name = bytes.fromhex(attribute["name"])
            value = bytes.fromhex(attribute["value"])
            if not 1 <= len(name) <= 255 or b"\0" in name or len(value) > 256 * 1024:
                integrity("invalid extended attribute bounds")
        elif record_type == 13:
            warning = parse_json(payload)
            if (current is not None or warning.get("schema") != "cpcp.metadata-warning.v1"
                    or warning["root"] not in {root["index"] for root in roots}
                    or not safe_relative(warning["path"]) or not warning["reason"]):
                integrity("invalid metadata warning record")
            metadata_warnings += 1
        elif record_type == 255:
            final = parse_json(payload)
            if current is not None or not context_seen or not header_seen or root_count != len(roots):
                integrity("incomplete snapshot before FINAL")
            if final["status"] != summary["status"] or final["stats"] != summary["stats"]:
                integrity("snapshot final summary mismatch")
    stats = summary["stats"]
    if (current is not None or not context_seen or not header_seen or root_count != len(roots)
            or int(stats["files"]) != files or int(stats.get("directories", "0")) != directories
            or int(stats.get("symlinks", "0")) != symlinks
            or int(stats["logical_bytes"]) != logical_bytes
            or int(stats["chunk_references"]) != chunk_references
            or int(stats["new_chunks"]) + int(stats["deduplicated_chunks"]) != chunk_references
            or int(stats.get("metadata_warnings", "0")) != metadata_warnings
            or (summary["status"] == "complete" and failures != 0)
            or (summary["status"] == "partial" and failures == 0)
            or ("selection" in stats
                and (int(stats["selection"]["policy_skipped_entries"]) != policy_skips
                     or int(stats["selection"]["failed_entries"]) != failures))):
        integrity("snapshot entry or selection statistics mismatch")
    digest, stored_length = reader.finish()
    if digest.hex() != summary["main"]["digest"] or stored_length != int(summary["main"]["stored_length"]):
        integrity("snapshot main digest or length mismatch")


def safe_label(label):
    return safe_relative(label, allow_empty=False) and "/" not in label


def safe_relative(path, allow_empty=True):
    if not path:
        return allow_empty
    if path.startswith("/") or "\0" in path or (len(path) >= 2 and path[0].isalpha() and path[1] == ":" and (len(path) == 2 or path[2] == "/")):
        return False
    return all(part not in ("", ".", "..") for part in path.split("/"))


def safe_windows_component(component):
    reserved = {"CON", "PRN", "AUX", "NUL"}
    base = component.split(".", 1)[0].upper()
    if base in reserved or (len(base) == 4 and base[:3] in ("COM", "LPT") and base[3] in "123456789"):
        return False
    return (bool(component) and component not in (".", "..")
            and not component.startswith(" ") and not component.endswith((" ", "."))
            and not any(ord(value) < 32 or value in '<>:"/\\|?*' for value in component))


def restore_path(destination, label, relative):
    if not safe_label(label) or not safe_relative(relative):
        integrity("unsafe restore path")
    components = [] if not relative else relative.split("/")
    if os.name == "nt" and not all(safe_windows_component(value) for value in [label, *components]):
        integrity("snapshot name is invalid on Windows")
    return destination.joinpath(label, *components)


def ensure_directories(path):
    absolute = path.absolute()
    current = Path(absolute.anchor)
    for component in absolute.parts[1:]:
        current /= component
        try:
            status = current.lstat()
        except FileNotFoundError:
            try:
                current.mkdir()
                status = current.lstat()
            except FileExistsError:
                status = current.lstat()
        if not stat.S_ISDIR(status.st_mode) or stat.S_ISLNK(status.st_mode):
            raise RecoverError(1, "destination contains a non-directory or symbolic link")
        if hasattr(status, "st_file_attributes") and status.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise RecoverError(1, "destination contains a reparse point")


def restore(summary, snapshot_key, id_key, chunk_key, destination):
    reader = MainReader(summary["main_path"], snapshot_key, context_from_json(summary))
    current = None
    identity = None
    output = None
    temporary = None
    expected_batch = 0
    directories = []
    try:
        ensure_directories(destination)
        for root in summary["roots"]:
            ensure_directories(restore_path(destination, root["label"], ""))
        while True:
            record = reader.next()
            if record is None:
                break
            record_type, payload = record
            if record_type == 9:
                directory = parse_json(payload)
                root = next(root for root in summary["roots"] if root["index"] == directory["root"])
                target = restore_path(destination, root["label"], directory["path"])
                ensure_directories(target)
                depth = directory["path"].count("/") + 2 if directory["path"] else 1
                while len(directories) >= depth:
                    path, mode, seconds, nanoseconds = directories.pop()
                    os.chmod(path, mode & ~0o6000)
                    os.utime(path, ns=(seconds * 1_000_000_000 + nanoseconds,) * 2)
                directories.append((target, directory["mode"], int(directory["mtime"]["seconds"]), directory["mtime"]["nanoseconds"]))
            elif record_type == 4:
                current = parse_json(payload)
                root = next(root for root in summary["roots"] if root["index"] == current["root"])
                if not current["path"]:
                    integrity("empty file path")
                target = restore_path(destination, root["label"], current["path"])
                ensure_directories(target.parent)
                identity = FileIdentity(
                    id_key,
                    int(current["size"]),
                    int(current["chunk_count"]),
                    summary["chunk_size"],
                )
                expected_batch = 0
                descriptor, temporary = tempfile.mkstemp(prefix="cpcp-recover-", dir=destination)
                output = os.fdopen(descriptor, "wb")
            elif record_type == 5:
                batch = parse_json(payload)
                if output is None or current is None or int(batch["file"]) != int(current["sequence"]) or int(batch["batch"]) != expected_batch:
                    integrity("restore batch sequence mismatch")
                expected_batch += 1
                for item in batch["chunks"]:
                    descriptor = (
                        bytes.fromhex(item["id"]),
                        item["plain"],
                        int(item["stored"]),
                        item.get("version", 1),
                        item.get("encoding", 0),
                    )
                    plaintext = read_chunk(summary["repository"], bytes.fromhex(summary["repository_uuid"]), chunk_key, id_key, descriptor, summary["chunk_size"])
                    identity.append(descriptor)
                    output.write(plaintext)
            elif record_type == 6:
                end = parse_json(payload)
                if output is None or current is None or int(end["file"]) != int(current["sequence"]):
                    integrity("restore file-end mismatch")
                if int(end["chunk_count"]) != int(current["chunk_count"]):
                    integrity("restore chunk count mismatch")
                if end["file_id"] != current["file_id"] or identity.finish().hex() != current["file_id"]:
                    integrity("restored file identity mismatch")
                output.flush()
                os.fsync(output.fileno())
                output.close()
                os.chmod(temporary, current["mode"] & ~0o6000)
                timestamp = int(current["mtime"]["seconds"]) * 1_000_000_000 + current["mtime"]["nanoseconds"]
                os.utime(temporary, ns=(timestamp, timestamp))
                root = next(root for root in summary["roots"] if root["index"] == current["root"])
                target = restore_path(destination, root["label"], current["path"])
                ensure_directories(target.parent)
                os.link(temporary, target, follow_symlinks=False)
                Path(temporary).unlink()
                current = None
                identity = None
                output = None
                temporary = None
            elif record_type == 10:
                link = parse_json(payload)
                root = next(root for root in summary["roots"] if root["index"] == link["root"])
                if not link["target"]:
                    integrity("empty symlink target")
                target = restore_path(destination, root["label"], link["path"])
                ensure_directories(target.parent)
                os.symlink(link["target"], target)
                timestamp = int(link["mtime"]["seconds"]) * 1_000_000_000 + link["mtime"]["nanoseconds"]
                try:
                    os.utime(target, ns=(timestamp, timestamp), follow_symlinks=False)
                except (NotImplementedError, OSError) as error:
                    print(f"Warning: symlink timestamp was not restored: {error}", file=sys.stderr)
        if current is not None:
            integrity("restore ended with an incomplete file")
        while directories:
            path, mode, seconds, nanoseconds = directories.pop()
            ensure_directories(path)
            os.chmod(path, mode & ~0o6000)
            os.utime(path, ns=(seconds * 1_000_000_000 + nanoseconds,) * 2)
        digest, stored_length = reader.finish()
        if digest.hex() != summary["main"]["digest"] or stored_length != int(summary["main"]["stored_length"]):
            integrity("restore digest mismatch")
    finally:
        if output is not None:
            output.close()
        if temporary is not None:
            try:
                Path(temporary).unlink()
            except FileNotFoundError:
                pass


def recover(repository, destination, password, generation=None, allow_partial=False):
    config, master, _ = load_config(repository, password)
    if config.get("format_version") != 1 or not 1024 * 1024 <= config.get("chunk_size", 0) <= 64 * 1024 * 1024:
        raise RecoverError(5, "unsupported or invalid repository configuration")
    snapshot_key = kdf(master, "snapshot")
    id_key = kdf(master, "id")
    chunk_key = kdf(master, "chunk")
    summaries = read_summary(repository, snapshot_key, bytes.fromhex(config["repository_uuid"]))
    if not summaries:
        raise RecoverError(1, "no snapshots are available")
    by_id = {item["snapshot_uuid"]: item for item in summaries}
    for item in summaries:
        if not item.get("has_parent"):
            continue
        if item.get("parent_uuid") == item["snapshot_uuid"]:
            integrity("snapshot is its own parent")
        parent = by_id.get(item.get("parent_uuid"))
        if parent is not None and (parent["main"]["digest"] != item.get("parent_summary_digest")
                                   or parent["lineage_uuid"] != item["lineage_uuid"]):
            integrity("active parent identity or lineage mismatch")
    summary = summaries[-1] if generation is None else next(
        (item for item in summaries if item["generation"] == generation),
        None,
    )
    if summary is None:
        raise RecoverError(1, "snapshot generation was not found")
    if summary.get("status") == "partial" and not allow_partial:
        raise RecoverError(2, "partial snapshot recovery requires --allow-partial")
    summary["repository"] = repository
    summary["chunk_size"] = config["chunk_size"]
    validate_manifest(summary, snapshot_key, id_key, chunk_key)
    destination.mkdir(parents=True, exist_ok=True)
    restore(summary, snapshot_key, id_key, chunk_key, destination)


def main():
    parser = argparse.ArgumentParser(description="Independent read-only cpcp recovery tool")
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--to", required=True, type=Path)
    parser.add_argument("--password-file", required=True, type=Path)
    parser.add_argument("--generation", type=int)
    parser.add_argument("--allow-partial", action="store_true")
    args = parser.parse_args()
    try:
        password = args.password_file.read_bytes()
        if password.endswith(b"\n"):
            password = password[:-1]
        if password.endswith(b"\r"):
            password = password[:-1]
        if not password or len(password) > 1024 or b"\n" in password or b"\r" in password:
            raise RecoverError(2, "invalid password file")
        print("Warning: lockless repository read; exclude concurrent writers and GC", file=sys.stderr)
        recover(args.repo, args.to, password, args.generation, args.allow_partial)
    except RecoverError as error:
        print(f"Error: {error}", file=sys.stderr)
        return error.code
    except Exception as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
