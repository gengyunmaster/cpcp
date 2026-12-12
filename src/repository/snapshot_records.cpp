#include "repository/snapshot.hpp"

#include "domain/strict_json.hpp"

#include <charconv>

namespace cpcp::repository {

using domain::Error;
using domain::ErrorCode;
using nlohmann::json;

namespace {

json parse_document(const storage::SpoolRecord& record, std::string_view schema) {
    const auto document = domain::parse_bounded_json(record.plaintext);
    if (!document) {
        throw std::invalid_argument("invalid snapshot record JSON");
    }
    if (!document->is_object() || document->at("schema").get<std::string>() != schema) {
        throw std::invalid_argument("unexpected snapshot record schema");
    }
    return *document;
}

std::string require_string(const json& object, std::string_view key) {
    auto value = domain::json_string(object.at(std::string(key)));
    if (!value) {
        throw std::invalid_argument(value.error().message);
    }
    return std::move(*value);
}

template<std::unsigned_integral T = std::uint64_t>
T require_uint(const json& object, std::string_view key) {
    auto value = domain::json_unsigned_as<T>(object.at(std::string(key)));
    if (!value) {
        throw std::invalid_argument(value.error().message);
    }
    return *value;
}

std::uint64_t require_uint_string(const json& object, std::string_view key) {
    auto value = domain::json_unsigned_string(object.at(std::string(key)));
    if (!value) {
        throw std::invalid_argument(value.error().message);
    }
    return *value;
}

std::int64_t require_int_string(const json& object, std::string_view key) {
    auto value = domain::json_signed_string(object.at(std::string(key)));
    if (!value) {
        throw std::invalid_argument(value.error().message);
    }
    return *value;
}

std::uint32_t require_nanoseconds(const json& object) {
    const auto value = require_uint<std::uint32_t>(object, "nanoseconds");
    if (value > 999999999) {
        throw std::invalid_argument("timestamp nanoseconds are out of range");
    }
    return value;
}

template<std::size_t N>
std::array<std::byte, N> require_hex(const json& object, std::string_view key) {
    const auto text = require_string(object, key);
    const auto decoded = domain::hex_decode<N>(text);
    if (!decoded) {
        throw std::invalid_argument("invalid hexadecimal field");
    }
    return *decoded;
}

domain::CompressionOptions parse_compression(const json& object) {
    domain::CompressionOptions compression;
    const auto mode = require_string(object, "mode");
    if (mode == "off") {
        compression.mode = domain::CompressionMode::off;
        if (!object.at("level").is_null()) {
            throw std::invalid_argument("disabled compression must have a null level");
        }
    } else if (mode == "auto") {
        compression.mode = domain::CompressionMode::automatic;
        const auto level = require_uint<std::uint32_t>(object, "level");
        if (level > static_cast<std::uint32_t>(domain::max_compression_level())) {
            throw std::invalid_argument("compression level is out of range");
        }
        compression.level = static_cast<int>(level);
    } else {
        throw std::invalid_argument("invalid compression mode");
    }
    const auto valid = domain::validate_compression_options(compression);
    if (!valid) {
        throw std::invalid_argument(valid.error().message);
    }
    return compression;
}

std::vector<domain::CompressionRule> parse_compression_rules(const json& object) {
    std::vector<domain::CompressionRule> rules;
    if (!object.contains("rules")) {
        return rules;
    }
    const auto& encoded = object.at("rules");
    if (!encoded.is_array() || encoded.size() > domain::max_compression_rules) {
        throw std::invalid_argument("invalid compression rule count");
    }
    for (const auto& item : encoded) {
        domain::CompressionRule rule;
        rule.pattern = require_string(item, "pattern");
        rule.compression = parse_compression(item);
        rules.push_back(std::move(rule));
    }
    const auto valid = domain::validate_compression_rules(rules);
    if (!valid) {
        throw std::invalid_argument(valid.error().message);
    }
    return rules;
}

SnapshotStats parse_stats(const json& object) {
    SnapshotStats stats;
    stats.files = require_uint_string(object, "files");
    stats.directories = require_uint_string(object, "directories");
    if (object.contains("symlinks")) {
        stats.symlinks = require_uint_string(object, "symlinks");
    }
    stats.logical_bytes = require_uint_string(object, "logical_bytes");
    stats.chunk_references = require_uint_string(object, "chunk_references");
    stats.new_chunks = require_uint_string(object, "new_chunks");
    stats.deduplicated_chunks = require_uint_string(object, "deduplicated_chunks");
    if (object.contains("source_reused_files")) {
        stats.source_reused_files = require_uint_string(object, "source_reused_files");
    }
    if (object.contains("current_validated_objects")) {
        stats.current_validated_objects = require_uint_string(object, "current_validated_objects");
    }
    if (object.contains("prior_evidence_objects")) {
        stats.prior_evidence_objects = require_uint_string(object, "prior_evidence_objects");
    }
    if (object.contains("metadata_warnings")) {
        stats.metadata_warnings = require_uint_string(object, "metadata_warnings");
    }
    stats.chunk_set_commitment = require_hex<32>(object, "chunk_set_commitment");
    if (object.contains("selection")) {
        const auto& selection = object.at("selection");
        stats.selection = SelectionStats{
            require_uint_string(selection, "policy_skipped_entries"),
            require_uint_string(selection, "failed_entries"),
        };
    }
    return stats;
}

std::optional<domain::NativeMetadata> parse_native_metadata(const json& document) {
    if (!document.contains("native") || document.at("native").is_null()) {
        return std::nullopt;
    }
    const auto& native = document.at("native");
    if (!native.is_object()) {
        throw std::invalid_argument("native metadata must be an object");
    }
    domain::NativeMetadata result;
    result.attributes = require_uint<std::uint32_t>(native, "attributes");
    if (!native.at("created_at").is_null()) {
        result.has_creation_time = true;
        const auto& created = native.at("created_at");
        result.creation_seconds = require_int_string(created, "seconds");
        result.creation_nanoseconds = require_nanoseconds(created);
    }
    return result;
}

int hex_digit(char value) {
    if (value >= '0' && value <= '9') {
        return value - '0';
    }
    if (value >= 'a' && value <= 'f') {
        return value - 'a' + 10;
    }
    if (value >= 'A' && value <= 'F') {
        return value - 'A' + 10;
    }
    throw std::invalid_argument("invalid hexadecimal metadata value");
}

domain::Bytes decode_hex_metadata(const json& object, std::string_view key) {
    const auto text = require_string(object, key);
    if (text.size() % 2 != 0) {
        throw std::invalid_argument("hexadecimal metadata has an odd length");
    }
    domain::Bytes result;
    result.reserve(text.size() / 2);
    for (std::size_t index = 0; index < text.size(); index += 2) {
        const auto high = hex_digit(text[index]);
        const auto low = hex_digit(text[index + 1]);
        result.push_back(static_cast<std::byte>((high << 4) | low));
    }
    return result;
}

}

domain::Result<crypto::SnapshotContext> parse_snapshot_context(
    const storage::SpoolRecord& record
) {
    try {
        const auto document = parse_document(record, "cpcp.snapshot-context.v1");
        crypto::SnapshotContext context;
        context.repository_uuid = require_hex<16>(document, "repository_uuid");
        context.storage_epoch = require_hex<16>(document, "storage_epoch");
        context.snapshot_uuid = require_hex<16>(document, "snapshot_uuid");
        context.lineage_uuid = require_hex<16>(document, "lineage_uuid");
        context.generation = require_uint_string(document, "generation");
        context.session_uuid = require_hex<16>(document, "session_uuid");
        return context;
    } catch (const std::exception& error) {
        return std::unexpected(Error{ErrorCode::integrity, error.what()});
    }
}

domain::Result<SnapshotHeaderInfo> parse_snapshot_header(
    const storage::SpoolRecord& record
) {
    try {
        const auto document = parse_document(record, "cpcp.snapshot-header.v1");
        SnapshotHeaderInfo header;
        const auto& created = document.at("created_at");
        header.created_seconds = require_int_string(created, "seconds");
        header.created_nanoseconds = require_nanoseconds(created);
        header.tool_version = require_string(document, "tool_version");
        if (document.contains("tag") && !document.at("tag").is_null()) {
            header.tag = require_string(document, "tag");
        }
        if (document.contains("selection")) {
            const auto& selection = document.at("selection");
            header.selection_policy.unsupported = require_string(selection, "unsupported");
            header.selection_policy.one_file_system = selection.at("one_file_system").get<bool>();
            if (selection.contains("exclusions")) {
                header.selection_policy.exclusions = selection.at("exclusions").get<std::vector<std::string>>();
            }
            if (selection.contains("symlinks")) {
                header.selection_policy.symlinks = selection.at("symlinks").get<bool>();
            }
            if (header.selection_policy.unsupported != "skip"
                && header.selection_policy.unsupported != "fail") {
                throw std::invalid_argument("invalid unsupported-entry policy");
            }
        }
        header.compression.level = domain::legacy_compression_level;
        if (document.contains("compression")) {
            header.compression = parse_compression(document.at("compression"));
            header.compression_rules = parse_compression_rules(document.at("compression"));
        }
        header.has_parent = document.at("has_parent").get<bool>();
        if (header.has_parent) {
            header.parent_uuid = require_hex<16>(document, "parent_uuid");
            header.parent_summary_digest = require_hex<32>(document, "parent_summary_digest");
        }
        return header;
    } catch (const std::exception& error) {
        return std::unexpected(Error{ErrorCode::integrity, error.what()});
    }
}

domain::Result<RootInfo> parse_root(const storage::SpoolRecord& record) {
    try {
        const auto document = parse_document(record, "cpcp.root.v1");
        return RootInfo{
            require_uint<std::uint32_t>(document, "index"),
            require_hex<16>(document, "uuid"),
            require_string(document, "label"),
            require_string(document, "path"),
        };
    } catch (const std::exception& error) {
        return std::unexpected(Error{ErrorCode::integrity, error.what()});
    }
}

domain::Result<DirectoryInfo> parse_directory(const storage::SpoolRecord& record) {
    try {
        const auto document = parse_document(record, "cpcp.directory.v1");
        const auto& mtime = document.at("mtime");
        DirectoryInfo result{
            require_uint<std::uint32_t>(document, "root"),
            require_string(document, "path"),
            require_int_string(mtime, "seconds"),
            require_nanoseconds(mtime),
            require_uint<std::uint32_t>(document, "mode"),
            std::nullopt,
        };
        result.native = parse_native_metadata(document);
        return result;
    } catch (const std::exception& error) {
        return std::unexpected(Error{ErrorCode::integrity, error.what()});
    }
}

domain::Result<SymlinkInfo> parse_symlink(const storage::SpoolRecord& record) {
    try {
        const auto document = parse_document(record, "cpcp.symlink.v1");
        const auto& mtime = document.at("mtime");
        return SymlinkInfo{
            require_uint<std::uint32_t>(document, "root"),
            require_string(document, "path"),
            require_string(document, "target"),
            require_int_string(mtime, "seconds"),
            require_nanoseconds(mtime),
            require_uint<std::uint32_t>(document, "mode"),
        };
    } catch (const std::exception& error) {
        return std::unexpected(Error{ErrorCode::integrity, error.what()});
    }
}

domain::Result<OwnershipInfo> parse_ownership(const storage::SpoolRecord& record) {
    try {
        const auto document = parse_document(record, "cpcp.ownership.v1");
        return OwnershipInfo{
            require_uint<std::uint32_t>(document, "root"),
            require_string(document, "path"),
            require_uint_string(document, "uid"),
            require_uint_string(document, "gid"),
            document.contains("mode") ? require_uint<std::uint32_t>(document, "mode") : 0,
        };
    } catch (const std::exception& error) {
        return std::unexpected(Error{ErrorCode::integrity, error.what()});
    }
}

domain::Result<ExtendedAttributeInfo> parse_extended_attribute(
    const storage::SpoolRecord& record
) {
    try {
        const auto document = parse_document(record, "cpcp.xattr.v1");
        const auto encoded_name = decode_hex_metadata(document, "name");
        if (encoded_name.empty() || encoded_name.size() > 255) {
            throw std::invalid_argument("extended attribute name is empty or too long");
        }
        std::string name;
        name.reserve(encoded_name.size());
        for (const auto value : encoded_name) {
            const auto character = std::to_integer<unsigned int>(value);
            if (character == 0) {
                throw std::invalid_argument("extended attribute name contains NUL");
            }
            name.push_back(static_cast<char>(character));
        }
        auto value = decode_hex_metadata(document, "value");
        if (value.size() > 256 * 1024) {
            throw std::invalid_argument("extended attribute value exceeds its limit");
        }
        return ExtendedAttributeInfo{
            require_uint<std::uint32_t>(document, "root"),
            require_string(document, "path"),
            std::move(name),
            std::move(value),
        };
    } catch (const std::exception& error) {
        return std::unexpected(Error{ErrorCode::integrity, error.what()});
    }
}

domain::Result<MetadataWarningInfo> parse_metadata_warning(const storage::SpoolRecord& record) {
    try {
        const auto document = parse_document(record, "cpcp.metadata-warning.v1");
        return MetadataWarningInfo{
            require_uint<std::uint32_t>(document, "root"),
            require_string(document, "path"),
            require_string(document, "reason"),
        };
    } catch (const std::exception& error) {
        return std::unexpected(Error{ErrorCode::integrity, error.what()});
    }
}

domain::Result<FileInfo> parse_file_header(const storage::SpoolRecord& record) {
    try {
        const auto document = parse_document(record, "cpcp.file.v1");
        const auto& mtime = document.at("mtime");
        FileInfo result{
            require_uint_string(document, "sequence"),
            require_uint<std::uint32_t>(document, "root"),
            require_string(document, "path"),
            require_uint_string(document, "size"),
            require_uint_string(document, "chunk_count"),
            require_hex<32>(document, "file_id"),
            require_int_string(mtime, "seconds"),
            require_nanoseconds(mtime),
            require_uint<std::uint32_t>(document, "mode"),
            std::nullopt,
        };
        result.native = parse_native_metadata(document);
        return result;
    } catch (const std::exception& error) {
        return std::unexpected(Error{ErrorCode::integrity, error.what()});
    }
}

domain::Result<ChunkBatch> parse_chunk_batch(const storage::SpoolRecord& record) {
    try {
        const auto document = parse_document(record, "cpcp.chunk-batch.v1");
        ChunkBatch batch;
        batch.file = require_uint_string(document, "file");
        batch.batch = require_uint_string(document, "batch");
        const auto& chunks = document.at("chunks");
        if (!chunks.is_array() || chunks.size() > 64) {
            throw std::invalid_argument("chunk batch must contain at most 64 descriptors");
        }
        for (const auto& chunk : chunks) {
            const auto encoding = chunk.contains("encoding")
                ? domain::json_unsigned_as<std::uint16_t>(chunk.at("encoding"))
                : domain::Result<std::uint16_t>(0);
            if (!encoding) {
                throw std::invalid_argument(encoding.error().message);
            }
            batch.chunks.push_back(crypto::ChunkDescriptor{
                require_hex<32>(chunk, "id"),
                require_uint<std::uint32_t>(chunk, "plain"),
                require_uint_string(chunk, "stored"),
                chunk.contains("version") ? require_uint<std::uint32_t>(chunk, "version") : 1,
                *encoding,
            });
        }
        return batch;
    } catch (const std::exception& error) {
        return std::unexpected(Error{ErrorCode::integrity, error.what()});
    }
}

domain::Result<FileEnd> parse_file_end(const storage::SpoolRecord& record) {
    try {
        const auto document = parse_document(record, "cpcp.file-end.v1");
        return FileEnd{
            require_uint_string(document, "file"),
            require_uint_string(document, "chunk_count"),
            require_hex<32>(document, "file_id"),
        };
    } catch (const std::exception& error) {
        return std::unexpected(Error{ErrorCode::integrity, error.what()});
    }
}

domain::Result<PolicySkip> parse_policy_skip(const storage::SpoolRecord& record) {
    try {
        const auto document = parse_document(record, "cpcp.policy-skip.v1");
        return PolicySkip{
            require_uint<std::uint32_t>(document, "root"),
            require_string(document, "path"),
            require_string(document, "reason"),
        };
    } catch (const std::exception& error) {
        return std::unexpected(Error{ErrorCode::integrity, error.what()});
    }
}

domain::Result<FailureInfo> parse_failure(const storage::SpoolRecord& record) {
    try {
        const auto document = parse_document(record, "cpcp.failure.v1");
        return FailureInfo{
            require_uint<std::uint32_t>(document, "root"),
            require_string(document, "path"),
            require_string(document, "reason"),
        };
    } catch (const std::exception& error) {
        return std::unexpected(Error{ErrorCode::integrity, error.what()});
    }
}

domain::Result<SnapshotStats> parse_final_stats(const storage::SpoolRecord& record) {
    try {
        const auto document = parse_document(record, "cpcp.snapshot-final.v1");
        return parse_stats(document.at("stats"));
    } catch (const std::exception& error) {
        return std::unexpected(Error{ErrorCode::integrity, error.what()});
    }
}

domain::Result<std::string> parse_final_status(const storage::SpoolRecord& record) {
    try {
        const auto document = parse_document(record, "cpcp.snapshot-final.v1");
        const auto status = require_string(document, "status");
        if (status != "complete" && status != "partial") {
            throw std::invalid_argument("invalid final snapshot status");
        }
        return status;
    } catch (const std::exception& error) {
        return std::unexpected(Error{ErrorCode::integrity, error.what()});
    }
}

}
