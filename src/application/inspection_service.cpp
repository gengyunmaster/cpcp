#include "application/inspection_service.hpp"

#include "application/progress.hpp"

#include "crypto/file_identity.hpp"
#include "domain/path.hpp"
#include "repository/chunk_store.hpp"
#include "repository/snapshot_index.hpp"
#include "platform/binary_file.hpp"
#include "platform/lock.hpp"
#include "platform/cancellation.hpp"

#include <array>
#include <chrono>
#include <cctype>
#include <filesystem>
#include <iostream>
#include <limits>
#include <map>
#include <optional>
#include <ranges>
#include <set>
#include <string>
#include <system_error>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace cpcp::application {

using domain::Error;
using domain::ErrorCode;
using repository::DirectoryInfo;
using repository::FileInfo;

namespace {

struct RemoveFile {
    std::filesystem::path path;
    ~RemoveFile() {
        std::error_code ignored;
        std::filesystem::remove(path, ignored);
    }
};

std::size_t path_depth(const std::string& path) {
    if (path.empty()) {
        return 0;
    }
    return 1 + static_cast<std::size_t>(std::ranges::count(path, '/'));
}

bool same_stats(
    const repository::SnapshotStats& left,
    const repository::SnapshotStats& right
) {
    return left.files == right.files
        && left.directories == right.directories
        && left.symlinks == right.symlinks
        && left.logical_bytes == right.logical_bytes
        && left.chunk_references == right.chunk_references
        && left.new_chunks == right.new_chunks
        && left.deduplicated_chunks == right.deduplicated_chunks
        && left.source_reused_files == right.source_reused_files
        && left.current_validated_objects == right.current_validated_objects
        && left.prior_evidence_objects == right.prior_evidence_objects
        && left.metadata_warnings == right.metadata_warnings
        && left.chunk_set_commitment == right.chunk_set_commitment
        && left.selection.has_value() == right.selection.has_value()
        && (!left.selection || !right.selection
            || (left.selection->policy_skipped_entries == right.selection->policy_skipped_entries
                && left.selection->failed_entries == right.selection->failed_entries));
}

domain::Result<std::uint64_t> verify_snapshot(
    const std::filesystem::path& repository,
    const repository::RepositoryConfig& config,
    const crypto::SecureKey& master,
    const repository::SnapshotSummary& summary,
    repository::ChunkStore& store,
    bool deep,
    ProgressReporter* progress = nullptr
) {
    auto reader = repository::SnapshotReader::open(repository, config, master, summary);
    if (!reader) {
        return std::unexpected(reader.error());
    }

    auto id_key = crypto::derive_key(master, crypto::KeyPurpose::content_id);
    if (!id_key) {
        return std::unexpected(id_key.error());
    }
    std::optional<FileInfo> current;
    std::optional<FileInfo> last_completed;
    std::optional<crypto::FileIdentityBuilder> identity;
    std::optional<std::uint64_t> last_sequence;
    std::uint64_t expected_batch = 0;
    std::uint64_t chunk_count = 0;
    std::uint64_t policy_skips = 0;
    std::uint64_t failures = 0;
    std::uint64_t metadata_warnings = 0;
    std::uint64_t files = 0;
    std::uint64_t directories = 0;
    std::uint64_t symlinks = 0;
    std::uint64_t logical_bytes = 0;
    std::size_t root_index = 0;
    bool context_seen = false;
    bool header_seen = false;
    bool final_seen = false;
    while (true) {
        auto record = reader->next();
        if (!record) {
            return std::unexpected(record.error());
        }
        if (!record->has_value()) {
            break;
        }
        switch ((*record)->type) {
        case crypto::RecordType::file_header: {
            auto header = repository::parse_file_header(**record);
            if (!header || current || !context_seen || !header_seen
                || root_index != summary.roots.size()
                || !std::ranges::any_of(summary.roots, [&](const repository::RootInfo& root) {
                    return root.index == header->root;
                })
                || (last_sequence && header->sequence <= *last_sequence)) {
                return std::unexpected(Error{ErrorCode::integrity, "invalid or nested file header"});
            }
            if (!domain::valid_snapshot_path(header->path, false)) {
                return std::unexpected(Error{ErrorCode::integrity, "unsafe snapshot path"});
            }
            if (header->size > std::numeric_limits<std::uint64_t>::max() - logical_bytes) {
                return std::unexpected(Error{ErrorCode::integrity, "snapshot logical byte count overflows"});
            }
            current = *header;
            last_sequence = header->sequence;
            last_completed.reset();
            expected_batch = 0;
            identity.emplace();
            const auto initialized = identity->initialize(
                *id_key,
                current->size,
                current->chunk_count,
                config.chunk_size
            );
            if (!initialized) {
                return std::unexpected(initialized.error());
            }
            break;
        }
        case crypto::RecordType::chunk_batch: {
            auto batch = repository::parse_chunk_batch(**record);
            if (!batch || !current || batch->file != current->sequence
                || batch->batch != expected_batch) {
                return std::unexpected(Error{ErrorCode::integrity, "invalid chunk batch sequence"});
            }
            ++expected_batch;
            for (const auto& chunk : batch->chunks) {
                if (!identity) {
                    return std::unexpected(Error{ErrorCode::integrity, "chunk batch has no file identity"});
                }
                const auto appended = identity->append(std::span(&chunk, 1));
                if (!appended) {
                    return std::unexpected(appended.error());
                }
                const repository::ChunkMetadata metadata{
                    chunk.chunk_id,
                    chunk.plaintext_length,
                    chunk.stored_length,
                    false,
                    chunk.format_version,
                    chunk.content_encoding,
                };
                if (deep) {
                    const auto validated = store.validate(metadata);
                    if (!validated) {
                        return std::unexpected(validated.error());
                    }
                } else {
                    const auto inspected = store.inspect(metadata);
                    if (!inspected) {
                        return std::unexpected(inspected.error());
                    }
                }
                ++chunk_count;
                if (progress) {
                    progress->advance(0, chunk.plaintext_length);
                }
            }
            break;
        }
        case crypto::RecordType::file_end: {
            auto end = repository::parse_file_end(**record);
            if (!end || !current || end->file != current->sequence
                || end->chunk_count != current->chunk_count
                || end->file_id != current->file_id || !identity) {
                return std::unexpected(Error{ErrorCode::integrity, "file-end does not match its header"});
            }
            const auto digest = identity->finish();
            if (!digest || *digest != current->file_id) {
                return std::unexpected(Error{ErrorCode::integrity, "file identity mismatch"});
            }
            last_completed = *current;
            ++files;
            if (progress) {
                progress->advance(1, 0);
            }
            logical_bytes += current->size;
            current.reset();
            identity.reset();
            break;
        }
        case crypto::RecordType::root: {
            auto root = repository::parse_root(**record);
            if (!root || !context_seen || !header_seen || current
                || root_index >= summary.roots.size() || !domain::valid_snapshot_path(root->label, false)) {
                return std::unexpected(Error{ErrorCode::integrity, "invalid root record"});
            }
            const auto& expected = summary.roots[root_index];
            if (root->index != expected.index || root->uuid != expected.uuid
                || root->label != expected.label || root->path != expected.path) {
                return std::unexpected(Error{ErrorCode::integrity, "snapshot root sequence mismatch"});
            }
            ++root_index;
            break;
        }
        case crypto::RecordType::directory: {
            auto directory = repository::parse_directory(**record);
            if (!directory || current || root_index != summary.roots.size()
                || !std::ranges::any_of(summary.roots, [&](const repository::RootInfo& root) {
                    return root.index == directory->root;
                })
                || !domain::valid_snapshot_path(directory->path, true)) {
                return std::unexpected(Error{ErrorCode::integrity, "invalid directory record"});
            }
            ++directories;
            last_completed.reset();
            break;
        }
        case crypto::RecordType::policy_skip: {
            auto skipped = repository::parse_policy_skip(**record);
            if (!skipped || current || root_index != summary.roots.size()
                || !std::ranges::any_of(summary.roots, [&](const repository::RootInfo& root) {
                    return root.index == skipped->root;
                })
                || !domain::valid_snapshot_path(skipped->path, true)) {
                return std::unexpected(Error{ErrorCode::integrity, "invalid policy-skip record"});
            }
            ++policy_skips;
            last_completed.reset();
            break;
        }
        case crypto::RecordType::failure: {
            auto failure = repository::parse_failure(**record);
            if (!failure || current || root_index != summary.roots.size()
                || !std::ranges::any_of(summary.roots, [&](const repository::RootInfo& root) {
                    return root.index == failure->root;
                })
                || !domain::valid_snapshot_path(failure->path, true)) {
                return std::unexpected(Error{ErrorCode::integrity, "invalid snapshot failure record"});
            }
            ++failures;
            last_completed.reset();
            break;
        }
        case crypto::RecordType::symlink: {
            const auto link = repository::parse_symlink(**record);
            if (!link || current || root_index != summary.roots.size()
                || !std::ranges::any_of(summary.roots, [&](const repository::RootInfo& root) {
                    return root.index == link->root;
                })
                || !domain::valid_snapshot_path(link->path, false) || link->target.empty()) {
                return std::unexpected(Error{ErrorCode::integrity, "invalid symlink record"});
            }
            ++symlinks;
            last_completed.reset();
            break;
        }
        case crypto::RecordType::ownership: {
            const auto ownership = repository::parse_ownership(**record);
            if (!ownership || !last_completed
                || ownership->root != last_completed->root
                || ownership->path != last_completed->path
                || ownership->mode != last_completed->mode
                || !domain::valid_snapshot_path(ownership->path, false)) {
                return std::unexpected(Error{ErrorCode::integrity, "invalid ownership record"});
            }
            last_completed.reset();
            break;
        }
        case crypto::RecordType::extended_attribute: {
            const auto attribute = repository::parse_extended_attribute(**record);
            if (!attribute || current || root_index != summary.roots.size()
                || !std::ranges::any_of(summary.roots, [&](const repository::RootInfo& root) {
                    return root.index == attribute->root;
                })
                || !domain::valid_snapshot_path(attribute->path, false)) {
                return std::unexpected(Error{ErrorCode::integrity, "invalid extended attribute record"});
            }
            break;
        }
        case crypto::RecordType::metadata_warning: {
            const auto warning = repository::parse_metadata_warning(**record);
            if (!warning || current || root_index != summary.roots.size()
                || !std::ranges::any_of(summary.roots, [&](const repository::RootInfo& root) {
                    return root.index == warning->root;
                })
                || !domain::valid_snapshot_path(warning->path, true)
                || warning->reason.empty()) {
                return std::unexpected(Error{ErrorCode::integrity, "invalid metadata warning record"});
            }
            ++metadata_warnings;
            break;
        }
        case crypto::RecordType::final_summary: {
            auto stats = repository::parse_final_stats(**record);
            auto status = repository::parse_final_status(**record);
            if (!stats || !status || final_seen || current || !context_seen || !header_seen
                || root_index != summary.roots.size()
                || !same_stats(*stats, summary.stats) || *status != summary.status) {
                return std::unexpected(Error{ErrorCode::integrity, "snapshot final semantics mismatch"});
            }
            final_seen = true;
            break;
        }
        case crypto::RecordType::snapshot_header: {
            auto header = repository::parse_snapshot_header(**record);
            if (!header || !context_seen || header_seen || root_index != 0 || chunk_count != 0
                || header->created_seconds != summary.created_seconds
                || header->created_nanoseconds != summary.created_nanoseconds
                || header->has_parent != summary.has_parent
                || (summary.has_parent
                    && (header->parent_uuid != summary.parent_uuid
                        || header->parent_summary_digest != summary.parent_summary_digest))
                || header->tag != summary.tag
                || header->selection_policy.unsupported != summary.selection_policy.unsupported
                || header->selection_policy.one_file_system != summary.selection_policy.one_file_system
                || header->selection_policy.exclusions != summary.selection_policy.exclusions
                || header->selection_policy.symlinks != summary.selection_policy.symlinks
                || header->compression != summary.compression
                || header->compression_rules != summary.compression_rules) {
                return std::unexpected(Error{ErrorCode::integrity, "snapshot header semantics mismatch"});
            }
            header_seen = true;
            break;
        }
        case crypto::RecordType::context: {
            const auto context = repository::parse_snapshot_context(**record);
            if (!context || context_seen || header_seen || root_index != 0
                || chunk_count != 0 || *context != summary.context) {
                return std::unexpected(Error{ErrorCode::integrity, "snapshot context record mismatch"});
            }
            context_seen = true;
            break;
        }
        }
    }
    if (current || identity || !context_seen || !header_seen || !final_seen
        || root_index != summary.roots.size()) {
        return std::unexpected(Error{ErrorCode::integrity, "snapshot is incomplete or missing identity records"});
    }
    if (summary.stats.files != files || summary.stats.directories != directories
        || summary.stats.symlinks != symlinks || summary.stats.logical_bytes != logical_bytes
        || summary.stats.chunk_references != chunk_count
        || summary.stats.new_chunks > summary.stats.chunk_references
        || summary.stats.deduplicated_chunks != summary.stats.chunk_references - summary.stats.new_chunks
        || summary.stats.source_reused_files > files) {
        return std::unexpected(Error{ErrorCode::integrity, "snapshot entry statistics mismatch"});
    }
    if ((summary.status == "complete" && failures != 0)
        || (summary.status == "partial" && failures == 0)
        || summary.stats.metadata_warnings != metadata_warnings
        || (summary.stats.selection
            && (summary.stats.selection->policy_skipped_entries != policy_skips
                || summary.stats.selection->failed_entries != failures))) {
        return std::unexpected(Error{ErrorCode::integrity, "snapshot selection statistics mismatch"});
    }
    return chunk_count;
}

std::string collision_key(std::string_view value, bool fold_case) {
    std::string key(value);
    if (fold_case) {
        std::ranges::transform(key, key.begin(), [](unsigned char character) {
            return static_cast<char>(std::tolower(character));
        });
    }
    return key;
}

std::filesystem::path output_path(
    const std::filesystem::path& destination,
    const repository::SnapshotSummary& summary,
    std::uint32_t root,
    const std::string& relative,
    bool strip_root,
    bool sanitize
) {
    const auto root_info = std::ranges::find_if(summary.roots, [&](const repository::RootInfo& candidate) {
        return candidate.index == root;
    });
    if (root_info == summary.roots.end()) {
        throw std::invalid_argument("snapshot root does not exist");
    }
    const auto& label = root_info->label;
    if (!domain::valid_snapshot_path(label, false) || label.contains('/')
        || !domain::valid_snapshot_path(relative, true)) {
        throw std::invalid_argument("unsafe restore path");
    }
    auto output = destination;
    const auto append = [&](std::string_view component) {
#ifdef _WIN32
        if (!sanitize && !domain::safe_windows_component(component)) {
            throw std::invalid_argument("snapshot name is invalid on Windows; use --sanitize-names");
        }
#endif
        output /= sanitize
            ? std::filesystem::path(domain::sanitize_path_component(component))
            : std::filesystem::path(component);
    };
    if (!strip_root) {
        append(label);
    }
    std::size_t begin = 0;
    while (!relative.empty() && begin <= relative.size()) {
        const auto end = relative.find('/', begin);
        append(std::string_view(relative).substr(
            begin,
            end == std::string::npos ? end : end - begin
        ));
        if (end == std::string::npos) {
            break;
        }
        begin = end + 1;
    }
    return output;
}

bool selected_restore_root(
    const repository::SnapshotSummary& summary,
    const RestoreOptions& options,
    std::uint32_t root
) {
    if (options.root && *options.root != root) {
        return false;
    }
    if (options.root_label) {
        const auto selected = std::ranges::find_if(summary.roots, [&](const repository::RootInfo& candidate) {
            return candidate.index == root;
        });
        return selected != summary.roots.end() && selected->label == *options.root_label;
    }
    return true;
}

bool selected_restore_path(const RestoreOptions& options, const std::string& path) {
    return options.paths.empty() || std::ranges::find(options.paths, path) != options.paths.end();
}

bool selected_restore_directory(const RestoreOptions& options, const DirectoryInfo& directory) {
    if (options.paths.empty() || directory.path.empty() || directory.path == ".") {
        return true;
    }
    return std::ranges::any_of(options.paths, [&](const std::string& target) {
        return target.starts_with(directory.path)
            && (target.size() == directory.path.size()
                || target[directory.path.size()] == '/');
    });
}

domain::Result<bool> plan_restore_destinations(
    const std::filesystem::path& repository,
    const repository::RepositoryConfig& config,
    const crypto::SecureKey& master,
    const repository::SnapshotSummary& summary,
    const RestoreOptions& options,
    const crypto::SecureKey& id_key
) {
    std::error_code error;
    const auto temporary_root = std::filesystem::temp_directory_path(error);
    if (error) {
        return std::unexpected(Error{ErrorCode::permanent_io, error.message()});
    }
    const auto temporary = temporary_root / ("cpcp-restore-" + domain::hex_encode(crypto::random_uuid()));
    auto destinations = repository::SnapshotPathIndex::create(temporary, id_key);
    if (!destinations) {
        return std::unexpected(destinations.error());
    }
    std::set<std::string> unmatched_paths(options.paths.begin(), options.paths.end());
    const auto add = [&](std::uint32_t root, const std::string& relative) -> domain::Result<void> {
        const auto output = output_path(
            options.destination,
            summary,
            root,
            relative,
            options.strip_root,
            options.sanitize_names
        );
        const auto native = output.lexically_relative(options.destination).generic_string();
        const auto key = collision_key(native, options.sanitize_names);
        return destinations->add(domain::Uuid{}, key, {});
    };
    const auto check_leaf_destination = [&](std::uint32_t root, const std::string& relative) -> domain::Result<void> {
        const auto output = output_path(
            options.destination,
            summary,
            root,
            relative,
            options.strip_root,
            options.sanitize_names
        );
        std::error_code status_error;
        const auto status = std::filesystem::symlink_status(output, status_error);
        if (status_error == std::errc::no_such_file_or_directory) {
            return {};
        }
        if (status_error) {
            return std::unexpected(Error{ErrorCode::permanent_io, status_error.message()});
        }
        if (std::filesystem::exists(status) && !options.overwrite) {
            return std::unexpected(Error{
                ErrorCode::conflict,
                "restore destination already exists; use --overwrite --yes to replace it: " + output.string(),
            });
        }
        return {};
    };
    for (const auto& root : summary.roots) {
        if (selected_restore_root(summary, options, root.index)) {
            const auto added = add(root.index, "");
            if (!added) {
                return std::unexpected(added.error());
            }
        }
    }

    auto reader = repository::SnapshotReader::open(repository, config, master, summary);
    if (!reader) {
        return std::unexpected(reader.error());
    }
    while (true) {
        auto record = reader->next();
        if (!record) {
            return std::unexpected(record.error());
        }
        if (!record->has_value()) {
            break;
        }
        if ((*record)->type == crypto::RecordType::directory) {
            const auto directory = repository::parse_directory(**record);
            if (!directory) {
                return std::unexpected(directory.error());
            }
            if (!selected_restore_root(summary, options, directory->root)
                || !selected_restore_directory(options, *directory)) {
                continue;
            }
            unmatched_paths.erase(directory->path);
            if (!directory->path.empty() && directory->path != ".") {
                const auto added = add(directory->root, directory->path);
                if (!added) {
                    return std::unexpected(added.error());
                }
            }
        } else if ((*record)->type == crypto::RecordType::file_header) {
            const auto file = repository::parse_file_header(**record);
            if (!file) {
                return std::unexpected(file.error());
            }
            if (!selected_restore_root(summary, options, file->root)
                || !selected_restore_path(options, file->path)) {
                continue;
            }
            unmatched_paths.erase(file->path);
            const auto available = check_leaf_destination(file->root, file->path);
            if (!available) {
                return std::unexpected(available.error());
            }
            const auto added = add(file->root, file->path);
            if (!added) {
                return std::unexpected(added.error());
            }
        } else if ((*record)->type == crypto::RecordType::symlink) {
            const auto link = repository::parse_symlink(**record);
            if (!link) {
                return std::unexpected(link.error());
            }
            if (!selected_restore_root(summary, options, link->root)
                || !selected_restore_path(options, link->path)) {
                continue;
            }
            unmatched_paths.erase(link->path);
            const auto available = check_leaf_destination(link->root, link->path);
            if (!available) {
                return std::unexpected(available.error());
            }
            const auto added = add(link->root, link->path);
            if (!added) {
                return std::unexpected(added.error());
            }
        }
    }
    const auto finished = destinations->finish();
    if (!finished) {
        return std::unexpected(Error{
            finished.error().code == ErrorCode::integrity ? ErrorCode::conflict : finished.error().code,
            "restore destination planning failed: " + finished.error().message,
        });
    }
    return unmatched_paths.empty();
}

domain::Result<void> apply_metadata(
    const std::filesystem::path& path,
    std::int64_t seconds,
    std::uint32_t nanoseconds,
    std::uint32_t mode,
    bool strict,
    bool restore_privileged,
    std::uint64_t& warnings
) {
    std::error_code error;
    const auto safe_mode = restore_privileged ? mode : mode & ~06000U;
    if (!restore_privileged && (mode & 06000U) != 0) {
        ++warnings;
        if (strict) {
            return std::unexpected(Error{ErrorCode::source_changed, "privileged permission bits were stripped"});
        }
    }
    std::filesystem::permissions(
        path,
        static_cast<std::filesystem::perms>(safe_mode),
        std::filesystem::perm_options::replace,
        error
    );
    if (error) {
        ++warnings;
        if (strict) {
            return std::unexpected(Error{ErrorCode::source_changed, error.message()});
        }
    }

    const auto timestamp = platform::set_modification_time(path, seconds, nanoseconds);
    if (!timestamp) {
        ++warnings;
        if (strict) {
            return std::unexpected(Error{ErrorCode::source_changed, timestamp.error().message});
        }
        return {};
    }
    const auto actual = std::filesystem::last_write_time(path, error);
    if (error) {
        ++warnings;
        if (strict) {
            return std::unexpected(Error{ErrorCode::source_changed, error.message()});
        }
        return {};
    }
    const auto total = std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::filesystem::file_time_type::clock::to_sys(actual).time_since_epoch()
    );
    const auto actual_seconds = std::chrono::floor<std::chrono::seconds>(total);
    const auto actual_nanoseconds = std::chrono::duration_cast<std::chrono::nanoseconds>(
        total - actual_seconds
    ).count();
    if (actual_seconds.count() != seconds
        || actual_nanoseconds != static_cast<std::int64_t>(nanoseconds)) {
        ++warnings;
        if (strict) {
            return std::unexpected(Error{ErrorCode::source_changed, "target filesystem changed the modification timestamp precision"});
        }
    }
    return {};
}

domain::Result<void> apply_native_metadata(
    const std::filesystem::path& path,
    const std::optional<domain::NativeMetadata>& native,
    bool strict,
    std::uint64_t& warnings
) {
    if (!native) {
        return {};
    }
    const auto applied = platform::apply_native_metadata(path, *native);
    if (!applied) {
        ++warnings;
        if (strict) {
            return std::unexpected(applied.error());
        }
    }
    return {};
}

}

domain::Result<RepositoryStats> repository_statistics(
    const std::filesystem::path& repository,
    const crypto::SecretBytes& password,
    bool repo_read_only
) {
    auto locks = repo_read_only
        ? domain::Result<platform::RepositoryLocks>{}
        : platform::RepositoryLocks::read(repository);
    if (!locks) {
        return std::unexpected(locks.error());
    }
    const auto unlocked = repository::load_config(repository, password);
    if (!unlocked) {
        return std::unexpected(unlocked.error());
    }
    const auto summaries = repository::list_snapshots(repository, unlocked->config, unlocked->master_key);
    if (!summaries) {
        return std::unexpected(summaries.error());
    }
    RepositoryStats report;
    report.snapshots = summaries->size();
    if (!summaries->empty()) {
        report.latest_generation = summaries->back().context.generation;
    }
    for (const auto& summary : *summaries) {
        report.logical_bytes += summary.stats.logical_bytes;
    }
    const auto scan = [&](const std::string& directory, const std::string& extension, std::uint64_t& files, std::uint64_t& stored, std::uint64_t& allocated) -> domain::Result<void> {
        std::error_code error;
        for (const auto& entry : std::filesystem::recursive_directory_iterator(repository / directory, error)) {
            if (!entry.is_regular_file() || (!extension.empty() && entry.path().extension() != extension)) {
                continue;
            }
            const auto size = entry.file_size(error);
            if (error) {
                return std::unexpected(Error{ErrorCode::permanent_io, error.message()});
            }
            ++files;
            stored += size;
#ifdef _WIN32
            allocated += size;
#else
            struct stat status {};
            if (stat(entry.path().c_str(), &status) != 0) {
                return std::unexpected(Error{ErrorCode::permanent_io, std::generic_category().message(errno)});
            }
            allocated += static_cast<std::uint64_t>(status.st_blocks) * 512;
#endif
        }
        if (error) {
            return std::unexpected(Error{ErrorCode::permanent_io, error.message()});
        }
        return {};
    };
    auto result = scan("chunks", "", report.chunk_objects, report.chunk_stored_bytes, report.chunk_allocated_bytes);
    if (!result) {
        return std::unexpected(result.error());
    }
    std::uint64_t main_objects = 0;
    std::uint64_t main_allocated = 0;
    result = scan("snapshots", ".snap", main_objects, report.snapshot_main_bytes, main_allocated);
    if (!result) {
        return std::unexpected(result.error());
    }
    std::uint64_t summaries_objects = 0;
    std::uint64_t summaries_allocated = 0;
    result = scan("snapshots", ".summary", summaries_objects, report.snapshot_summary_bytes, summaries_allocated);
    if (!result) {
        return std::unexpected(result.error());
    }
    std::uint64_t ignored = 0;
    std::uint64_t ignored_allocated = 0;
    result = scan("sessions", "", report.session_files, ignored, ignored_allocated);
    if (!result) {
        return std::unexpected(result.error());
    }
    result = scan("cache", "", report.cache_files, ignored, ignored_allocated);
    if (!result) {
        return std::unexpected(result.error());
    }
    result = scan("quarantine", "", report.quarantine_files, ignored, ignored_allocated);
    if (!result) {
        return std::unexpected(result.error());
    }
    result = scan("trash", "", report.trash_files, ignored, ignored_allocated);
    if (!result) {
        return std::unexpected(result.error());
    }
    return report;
}

domain::Result<repository::SnapshotSummary> resolve_snapshot(
    const std::vector<repository::SnapshotSummary>& snapshots,
    const SnapshotRequest& request
) {
    if (snapshots.empty()) {
        return std::unexpected(Error{ErrorCode::permanent_io, "no snapshots are available"});
    }
    if (request.generation) {
        const auto selected = std::ranges::find_if(snapshots, [&](const repository::SnapshotSummary& candidate) {
            return candidate.context.generation == *request.generation;
        });
        if (selected == snapshots.end()) {
            return std::unexpected(Error{ErrorCode::permanent_io, "snapshot generation was not found"});
        }
        return *selected;
    }
    if (request.latest_complete) {
        auto reversed = std::views::reverse(snapshots);
        const auto selected = std::ranges::find_if(
            reversed,
            [](const repository::SnapshotSummary& candidate) {
                return candidate.status == "complete";
            }
        );
        if (selected == reversed.end()) {
            return std::unexpected(Error{ErrorCode::permanent_io, "no complete snapshot is available"});
        }
        return *selected;
    }
    return snapshots.back();
}

domain::Result<std::uint64_t> verify_snapshot_manifest(
    const std::filesystem::path& repository,
    const repository::RepositoryConfig& config,
    const crypto::SecureKey& master,
    const repository::SnapshotSummary& summary,
    repository::ChunkStore& store,
    bool deep
) {
    return verify_snapshot(repository, config, master, summary, store, deep);
}

domain::Result<RestoreReport> restore_snapshot(
    const std::filesystem::path& repository,
    const crypto::SecretBytes& password,
    std::optional<std::uint64_t> generation,
    const RestoreOptions& options
) {
    try {
    if (options.destination.empty()) {
        return std::unexpected(Error{ErrorCode::usage, "restore destination is required"});
    }
    if (options.overwrite && !options.yes) {
        return std::unexpected(Error{ErrorCode::usage, "overwrite requires --yes"});
    }
    auto unlocked = repository::load_config(repository, password);
    if (!unlocked) {
        return std::unexpected(unlocked.error());
    }
    auto locks = options.repo_read_only
        ? domain::Result<platform::RepositoryLocks>{}
        : platform::RepositoryLocks::read(repository);
    if (!locks) {
        return std::unexpected(locks.error());
    }
    auto summaries = repository::list_snapshots(repository, unlocked->config, unlocked->master_key);
    if (!summaries) {
        return std::unexpected(summaries.error());
    }
    const auto selected = resolve_snapshot(*summaries, SnapshotRequest{generation, options.latest_complete});
    if (!selected) {
        return std::unexpected(selected.error());
    }
    const auto summary = std::make_optional(*selected);
    if (summary->status == "partial" && !options.allow_partial) {
        return std::unexpected(Error{ErrorCode::usage, "restoring a partial snapshot requires --allow-partial"});
    }
    if (options.root && options.root_label) {
        return std::unexpected(Error{ErrorCode::usage, "root index and label are mutually exclusive"});
    }
    for (const auto& path : options.paths) {
        if (!domain::valid_snapshot_path(path, false)) {
            return std::unexpected(Error{ErrorCode::usage, "restore paths must remain relative to their root"});
        }
    }
    if (!options.paths.empty() && !options.root && summary->roots.size() != 1) {
        return std::unexpected(Error{ErrorCode::usage, "--root is required with --path in a multi-root snapshot"});
    }
    if (options.root && !std::ranges::any_of(summary->roots, [&](const repository::RootInfo& root) {
        return root.index == *options.root;
    })) {
        return std::unexpected(Error{ErrorCode::usage, "requested root does not exist"});
    }
    if (options.root_label && !std::ranges::any_of(summary->roots, [&](const repository::RootInfo& root) {
        return root.label == *options.root_label;
    })) {
        return std::unexpected(Error{ErrorCode::usage, "requested root label does not exist"});
    }

    ProgressReporter progress(options.progress, std::cerr);
    progress.set_stage("Planning");
    auto store = repository::ChunkStore::create(repository, unlocked->config, unlocked->master_key);
    if (!store) {
        return std::unexpected(store.error());
    }
    const auto verified = verify_snapshot(repository, unlocked->config, unlocked->master_key, *summary, *store, false);
    if (!verified) {
        return std::unexpected(verified.error());
    }
    auto id_key = crypto::derive_key(unlocked->master_key, crypto::KeyPurpose::content_id);
    if (!id_key) {
        return std::unexpected(id_key.error());
    }
    const auto planned = plan_restore_destinations(
        repository,
        unlocked->config,
        unlocked->master_key,
        *summary,
        options,
        *id_key
    );
    if (!planned) {
        return std::unexpected(planned.error());
    }
    if (!*planned) {
        return std::unexpected(Error{ErrorCode::permanent_io, "one or more requested restore paths were not found"});
    }
    progress.set_stage("Restoring");

    std::error_code filesystem_error;
    if (!options.dry_run) {
        const auto created = platform::create_directories_no_follow(options.destination);
        if (!created) {
            return std::unexpected(created.error());
        }
    }
    auto reader = repository::SnapshotReader::open(repository, unlocked->config, unlocked->master_key, *summary);
    if (!reader) {
        return std::unexpected(reader.error());
    }

    RestoreReport report;
    report.snapshot_generation = summary->context.generation;
    report.snapshot_status = summary->status;
    std::optional<FileInfo> current;
    std::optional<crypto::FileIdentityBuilder> identity;
    std::optional<platform::BinaryFile> output;
    std::filesystem::path temporary;
    std::optional<RemoveFile> temporary_cleanup;
    std::vector<std::pair<DirectoryInfo, std::filesystem::path>> directories;
    std::uint64_t expected_batch = 0;
    std::uint64_t progress_bytes = 0;
    std::optional<platform::BinaryFile> name_map;
    std::filesystem::path name_map_path = options.name_map.empty()
        ? options.destination / "cpcp-name-map.ndjson"
        : options.name_map;
    if (options.sanitize_names && !options.dry_run) {
        if (!name_map_path.parent_path().empty()) {
            const auto created_parent = platform::create_directories_no_follow(name_map_path.parent_path());
            if (!created_parent) {
                return std::unexpected(created_parent.error());
            }
        }
        auto created = platform::BinaryFile::create_new(name_map_path);
        if (!created) {
            return std::unexpected(created.error());
        }
        name_map.emplace(std::move(created).value());
    }
    const auto mapped_path = [&](std::uint32_t root, const std::string& relative) {
        return output_path(
            options.destination,
            *summary,
            root,
            relative,
            options.strip_root,
            options.sanitize_names
        );
    };
    const auto record_mapping = [&](std::uint32_t root, const std::string& original, const std::filesystem::path& restored) -> domain::Result<void> {
        if (!name_map) {
            return {};
        }
        const auto root_info = std::ranges::find_if(summary->roots, [&](const repository::RootInfo& candidate) {
            return candidate.index == root;
        });
        const auto document = nlohmann::json{
            {"schema", "cpcp.restore-name-map.v1"},
            {"root", root},
            {"original_root_label", root_info == summary->roots.end() ? "" : root_info->label},
            {"original_path", original},
            {"restored_path", restored.lexically_relative(options.destination).generic_string()},
        };
        const auto text = document.dump() + "\n";
        return name_map->write_all(std::as_bytes(std::span(text)));
    };

    if (!options.dry_run) {
        for (const auto& root : summary->roots) {
            if (!selected_restore_root(*summary, options, root.index)) {
                continue;
            }
            const auto created_root = platform::create_directories_no_follow(mapped_path(root.index, ""));
            if (!created_root) {
                return std::unexpected(created_root.error());
            }
        }
    }

    const auto selected_root = [&](std::uint32_t root) {
        return selected_restore_root(*summary, options, root);
    };
    const auto selected_file = [&](const FileInfo& file) {
        return selected_root(file.root) && selected_restore_path(options, file.path);
    };
    const auto selected_directory = [&](const DirectoryInfo& directory) {
        return selected_root(directory.root) && selected_restore_directory(options, directory);
    };
    const auto pop_directories = [&](std::size_t depth) -> domain::Result<void> {
        while (directories.size() > depth) {
            auto result = apply_metadata(
                directories.back().second,
                directories.back().first.mtime_seconds,
                directories.back().first.mtime_nanoseconds,
                directories.back().first.mode,
                options.strict_metadata,
                options.restore_privileged_bits,
                report.metadata_warnings
            );
            if (!result) {
                return std::unexpected(result.error());
            }
            result = apply_native_metadata(
                directories.back().second,
                directories.back().first.native,
                options.strict_metadata,
                report.metadata_warnings
            );
            if (!result) {
                return std::unexpected(result.error());
            }
            directories.pop_back();
            ++report.directories;
        }
        return domain::Result<void>{};
    };

    while (true) {
        auto record = reader->next();
        if (!record) {
            return std::unexpected(record.error());
        }
        if (!record->has_value()) {
            break;
        }
        switch ((*record)->type) {
        case crypto::RecordType::directory: {
            auto directory = repository::parse_directory(**record);
            if (!directory) {
                return std::unexpected(directory.error());
            }
            if (selected_directory(*directory)) {
                const auto depth = path_depth(directory->path) + 1;
                const auto popped = pop_directories(depth);
                if (!popped) {
                    return std::unexpected(popped.error());
                }
                auto path = mapped_path(directory->root, directory->path);
                if (options.dry_run) {
                    ++report.directories;
                    break;
                }
                const auto created_directory = platform::create_directories_no_follow(path);
                if (!created_directory) {
                    return std::unexpected(created_directory.error());
                }
                directories.emplace_back(*directory, path);
                const auto mapped = record_mapping(directory->root, directory->path, path);
                if (!mapped) {
                    return std::unexpected(mapped.error());
                }
            }
            break;
        }
        case crypto::RecordType::file_header: {
            auto header = repository::parse_file_header(**record);
            if (!header) {
                return std::unexpected(header.error());
            }
            current = *header;
            expected_batch = 0;
            if (!selected_file(*header)) {
                break;
            }
            if (options.dry_run) {
                static_cast<void>(mapped_path(current->root, current->path));
                ++report.files;
                progress_bytes += current->size;
                progress.update(report.files, progress_bytes);
                break;
            }
            temporary = options.destination / "tmp"
                / (domain::hex_encode(crypto::random_uuid()) + ".part");
            const auto created_temporary_directory = platform::create_directories_no_follow(temporary.parent_path());
            if (!created_temporary_directory) {
                return std::unexpected(created_temporary_directory.error());
            }
            auto created_output = platform::BinaryFile::create_new(temporary);
            if (!created_output) {
                return std::unexpected(created_output.error());
            }
            output.emplace(std::move(created_output).value());
            temporary_cleanup.emplace(temporary);
            identity.emplace();
            const auto initialized = identity->initialize(
                *id_key,
                current->size,
                current->chunk_count,
                unlocked->config.chunk_size
            );
            if (!initialized) {
                return std::unexpected(initialized.error());
            }
            break;
        }
        case crypto::RecordType::chunk_batch: {
            auto batch = repository::parse_chunk_batch(**record);
            if (!batch || !current || batch->file != current->sequence
                || batch->batch != expected_batch) {
                return std::unexpected(Error{ErrorCode::integrity, "restore batch sequence mismatch"});
            }
            ++expected_batch;
            if (!output || !identity) {
                break;
            }
            for (const auto& chunk : batch->chunks) {
                const auto cancelled = platform::check_cancellation();
                if (!cancelled) {
                    return std::unexpected(cancelled.error());
                }
                const repository::ChunkMetadata metadata{
                    chunk.chunk_id,
                    chunk.plaintext_length,
                    chunk.stored_length,
                    false,
                    chunk.format_version,
                    chunk.content_encoding,
                };
                auto plaintext = store->get(metadata);
                if (!plaintext) {
                    return std::unexpected(plaintext.error());
                }
                const auto appended = identity->append(std::span(&chunk, 1));
                if (!appended) {
                    return std::unexpected(appended.error());
                }
                const auto written = output->write_all(*plaintext);
                if (!written) {
                    return std::unexpected(written.error());
                }
                progress_bytes += chunk.plaintext_length;
                progress.update(report.files, progress_bytes);
            }
            break;
        }
        case crypto::RecordType::file_end: {
            auto end = repository::parse_file_end(**record);
            if (!end || !current || end->file != current->sequence
                || end->chunk_count != current->chunk_count
                || end->file_id != current->file_id) {
                return std::unexpected(Error{ErrorCode::integrity, "restore file-end mismatch"});
            }
            if (output && identity) {
                const auto digest = identity->finish();
                if (!digest || *digest != current->file_id) {
                    return std::unexpected(Error{ErrorCode::integrity, "restored file identity mismatch"});
                }
                auto result = output->flush();
                if (!result) {
                    return std::unexpected(result.error());
                }
                result = output->close();
                if (!result) {
                    return std::unexpected(result.error());
                }
                output.reset();
                const auto final = mapped_path(current->root, current->path);
                const auto created_parent = platform::create_directories_no_follow(final.parent_path());
                if (!created_parent) {
                    return std::unexpected(created_parent.error());
                }
                result = apply_metadata(
                    temporary,
                    current->mtime_seconds,
                    current->mtime_nanoseconds,
                    current->mode,
                    options.strict_metadata,
                    options.restore_privileged_bits,
                    report.metadata_warnings
                );
                if (!result) {
                    return std::unexpected(result.error());
                }
                result = apply_native_metadata(
                    temporary,
                    current->native,
                    options.strict_metadata,
                    report.metadata_warnings
                );
                if (!result) {
                    return std::unexpected(result.error());
                }
                if (options.overwrite) {
                    result = platform::replace_file(temporary, final);
                } else {
                    result = platform::publish_no_replace(temporary, final);
                }
                if (!result) {
                    return std::unexpected(result.error());
                }
                result = platform::sync_directory(final.parent_path());
                if (!result) {
                    return std::unexpected(result.error());
                }
                const auto mapped = record_mapping(current->root, current->path, final);
                if (!mapped) {
                    return std::unexpected(mapped.error());
                }
                ++report.files;
                progress.update(report.files, progress_bytes);
            }
            current.reset();
            identity.reset();
            output.reset();
            temporary_cleanup.reset();
            temporary.clear();
            break;
        }
        case crypto::RecordType::symlink: {
            const auto link = repository::parse_symlink(**record);
            if (!link) {
                return std::unexpected(link.error());
            }
            if (!selected_root(link->root) || !selected_restore_path(options, link->path)) {
                break;
            }
            const auto final = mapped_path(link->root, link->path);
            if (options.dry_run) {
                ++report.symlinks;
                break;
            }
            const auto created_parent = platform::create_directories_no_follow(final.parent_path());
            if (!created_parent) {
                return std::unexpected(created_parent.error());
            }
            const auto temporary = options.destination / "tmp"
                / (domain::hex_encode(crypto::random_uuid()) + ".link");
            const auto created_temporary_directory = platform::create_directories_no_follow(temporary.parent_path());
            if (!created_temporary_directory) {
                return std::unexpected(created_temporary_directory.error());
            }
            std::filesystem::create_symlink(link->target, temporary, filesystem_error);
            if (filesystem_error) {
                return std::unexpected(Error{ErrorCode::permanent_io, filesystem_error.message()});
            }
            RemoveFile cleanup{temporary};
#ifndef _WIN32
            const auto timestamp = platform::set_modification_time(temporary, link->mtime_seconds, link->mtime_nanoseconds);
            if (!timestamp) {
                ++report.metadata_warnings;
                if (options.strict_metadata) {
                    return std::unexpected(timestamp.error());
                }
            }
#else
            ++report.metadata_warnings;
            if (options.strict_metadata) {
                return std::unexpected(Error{ErrorCode::unsupported, "Windows symlink timestamps are not supported"});
            }
#endif
            const auto published = options.overwrite
                ? platform::replace_file(temporary, final)
                : platform::publish_no_replace(temporary, final);
            if (!published) {
                return std::unexpected(published.error());
            }
            const auto synced = platform::sync_directory(final.parent_path());
            if (!synced) {
                return std::unexpected(synced.error());
            }
            const auto mapped = record_mapping(link->root, link->path, final);
            if (!mapped) {
                return std::unexpected(mapped.error());
            }
            ++report.symlinks;
            break;
        }
        case crypto::RecordType::ownership: {
            const auto ownership = repository::parse_ownership(**record);
            if (!ownership) {
                return std::unexpected(ownership.error());
            }
            if (!options.restore_ownership || !selected_root(ownership->root)
                || !selected_restore_path(options, ownership->path) || options.dry_run) {
                break;
            }
            const auto path = output_path(
                options.destination,
                *summary,
                ownership->root,
                ownership->path,
                options.strip_root,
                options.sanitize_names
            );
            const auto changed = platform::set_ownership(path, ownership->uid, ownership->gid);
            if (!changed) {
                ++report.metadata_warnings;
                if (options.strict_metadata) {
                    return std::unexpected(changed.error());
                }
            } else if (options.restore_privileged_bits) {
                std::filesystem::permissions(
                    path,
                    static_cast<std::filesystem::perms>(ownership->mode),
                    std::filesystem::perm_options::replace,
                    filesystem_error
                );
                if (filesystem_error) {
                    ++report.metadata_warnings;
                    if (options.strict_metadata) {
                        return std::unexpected(Error{ErrorCode::permanent_io, filesystem_error.message()});
                    }
                }
            }
            break;
        }
        case crypto::RecordType::root:
        case crypto::RecordType::context:
        case crypto::RecordType::snapshot_header:
        case crypto::RecordType::policy_skip:
        case crypto::RecordType::failure:
            break;
        case crypto::RecordType::extended_attribute: {
            const auto attribute = repository::parse_extended_attribute(**record);
            if (!attribute) {
                return std::unexpected(attribute.error());
            }
            if (!std::ranges::any_of(summary->roots, [&](const repository::RootInfo& root) {
                    return root.index == attribute->root;
                })
                || !domain::valid_snapshot_path(attribute->path, false)) {
                return std::unexpected(Error{ErrorCode::integrity, "invalid extended attribute restore record"});
            }
            if (!selected_root(attribute->root) || !selected_restore_path(options, attribute->path)
                || !options.restore_extended_attributes || options.dry_run) {
                break;
            }
            const auto final = mapped_path(attribute->root, attribute->path);
            const auto applied = platform::set_extended_attribute(
                final,
                attribute->name,
                attribute->value
            );
            if (!applied) {
                ++report.metadata_warnings;
                if (options.strict_metadata) {
                    return std::unexpected(applied.error());
                }
            }
            break;
        }
        case crypto::RecordType::metadata_warning: {
            const auto warning = repository::parse_metadata_warning(**record);
            if (!warning) {
                return std::unexpected(warning.error());
            }
            if (!std::ranges::any_of(summary->roots, [&](const repository::RootInfo& root) {
                    return root.index == warning->root;
                })
                || !domain::valid_snapshot_path(warning->path, true)
                || warning->reason.empty()) {
                return std::unexpected(Error{ErrorCode::integrity, "invalid metadata warning restore record"});
            }
            break;
        }
        case crypto::RecordType::final_summary:
            break;
        }
    }
    progress.set_stage("Finalizing");
    const auto popped = pop_directories(0);
    if (!popped) {
        return std::unexpected(popped.error());
    }
    if (current || identity || output) {
        return std::unexpected(Error{ErrorCode::integrity, "restore ended with an incomplete file"});
    }
    if (name_map) {
        const auto flushed = name_map->flush();
        if (!flushed) {
            return std::unexpected(flushed.error());
        }
        const auto closed = name_map->close();
        if (!closed) {
            return std::unexpected(closed.error());
        }
        name_map.reset();
    }
    progress.complete();
    return report;
    } catch (const std::exception& error) {
        return std::unexpected(Error{ErrorCode::conflict, error.what()});
    }
}

domain::Result<VerifyReport> verify_repository(
    const std::filesystem::path& repository,
    const crypto::SecretBytes& password,
    const VerifyOptions& options
) {
    if (options.refresh_validation_cache && !options.deep) {
        return std::unexpected(Error{ErrorCode::usage, "--refresh-validation-cache requires --deep"});
    }
    if (options.refresh_validation_cache && options.repo_read_only) {
        return std::unexpected(Error{ErrorCode::usage, "cache refresh is incompatible with --repo-read-only"});
    }
    auto unlocked = repository::load_config(repository, password);
    if (!unlocked) {
        return std::unexpected(unlocked.error());
    }
    auto locks = options.repo_read_only
        ? domain::Result<platform::RepositoryLocks>{}
        : platform::RepositoryLocks::read(repository);
    if (!locks) {
        return std::unexpected(locks.error());
    }
    auto store = repository::ChunkStore::create(repository, unlocked->config, unlocked->master_key);
    if (!store) {
        return std::unexpected(store.error());
    }
    const auto summaries = repository::list_snapshots(repository, unlocked->config, unlocked->master_key);
    if (!summaries) {
        return std::unexpected(summaries.error());
    }

    std::map<std::string, const repository::SnapshotSummary*> by_id;
    for (const auto& summary : *summaries) {
        by_id.emplace(domain::hex_encode(summary.context.snapshot_uuid), &summary);
    }
    for (const auto& summary : *summaries) {
        if (!summary.has_parent) {
            continue;
        }
        if (summary.parent_uuid == summary.context.snapshot_uuid) {
            return std::unexpected(Error{ErrorCode::integrity, "snapshot is its own parent"});
        }
        const auto parent = by_id.find(domain::hex_encode(summary.parent_uuid));
        if (parent != by_id.end()
            && (parent->second->main_ciphertext_digest != summary.parent_summary_digest
                || parent->second->context.lineage_uuid != summary.context.lineage_uuid)) {
            return std::unexpected(Error{ErrorCode::integrity, "active parent identity or lineage mismatch"});
        }
    }

    VerifyReport report;
    report.degraded_redundancy = unlocked->degraded_redundancy;
    ProgressReporter progress(options.progress, std::cerr);
    progress.set_stage("Verifying");
    for (const auto& summary : *summaries) {
        const auto checked = verify_snapshot(repository, unlocked->config, unlocked->master_key, summary, *store, options.deep, &progress);
        if (!checked) {
            return std::unexpected(checked.error());
        }
        ++report.snapshots;
        report.chunks += *checked;
    }
    if (options.refresh_validation_cache) {
        auto cache_lock = platform::FileLock::acquire(repository / "cache.lock", platform::LockMode::exclusive);
        if (!cache_lock) {
            report.cache_error = cache_lock.error().message;
            return report;
        }
        const auto refreshed = repository::ValidationCache::write(
            repository,
            unlocked->config,
            unlocked->master_key,
            store->validated_objects()
        );
        if (!refreshed) {
            report.cache_error = refreshed.error().message;
        } else {
            report.cache_updated = true;
        }
    }
    progress.complete();
    return report;
}

domain::Result<BrowseReport> browse_snapshot(
    const std::filesystem::path& repository,
    const crypto::SecretBytes& password,
    const BrowseOptions& options,
    bool repo_read_only,
    const SnapshotEntrySink& sink
) {
    if (!sink) {
        return std::unexpected(Error{ErrorCode::usage, "a snapshot entry consumer is required"});
    }
    if (options.root && options.root_label) {
        return std::unexpected(Error{ErrorCode::usage, "root index and label are mutually exclusive"});
    }
    if (!options.path_prefix.empty() && !domain::valid_snapshot_path(options.path_prefix, false)) {
        return std::unexpected(Error{ErrorCode::usage, "browse path must remain relative to its root"});
    }
    if (options.glob.size() > 512) {
        return std::unexpected(Error{ErrorCode::usage, "snapshot find pattern is too long"});
    }
    if (options.entry_type && *options.entry_type != "file"
        && *options.entry_type != "directory" && *options.entry_type != "symlink") {
        return std::unexpected(Error{ErrorCode::usage, "invalid snapshot entry type"});
    }

    auto unlocked = repository::load_config(repository, password);
    if (!unlocked) {
        return std::unexpected(unlocked.error());
    }
    auto locks = repo_read_only
        ? domain::Result<platform::RepositoryLocks>{}
        : platform::RepositoryLocks::read(repository);
    if (!locks) {
        return std::unexpected(locks.error());
    }
    const auto summaries = repository::list_snapshots(repository, unlocked->config, unlocked->master_key);
    if (!summaries) {
        return std::unexpected(summaries.error());
    }
    const auto selected = resolve_snapshot(*summaries, options.snapshot);
    if (!selected) {
        return std::unexpected(selected.error());
    }
    if (options.root && !std::ranges::any_of(selected->roots, [&](const repository::RootInfo& root) {
        return root.index == *options.root;
    })) {
        return std::unexpected(Error{ErrorCode::usage, "requested root index does not exist"});
    }
    if (options.root_label && !std::ranges::any_of(selected->roots, [&](const repository::RootInfo& root) {
        return root.label == *options.root_label;
    })) {
        return std::unexpected(Error{ErrorCode::usage, "requested root label does not exist"});
    }

    auto store = repository::ChunkStore::create(repository, unlocked->config, unlocked->master_key);
    if (!store) {
        return std::unexpected(store.error());
    }
    const auto verified = verify_snapshot(repository, unlocked->config, unlocked->master_key, *selected, *store, false);
    if (!verified) {
        return std::unexpected(verified.error());
    }
    auto reader = repository::SnapshotReader::open(repository, unlocked->config, unlocked->master_key, *selected);
    if (!reader) {
        return std::unexpected(reader.error());
    }

    const auto glob_match = [](std::string_view pattern, std::string_view text) {
        std::size_t pattern_index = 0;
        std::size_t text_index = 0;
        std::size_t star = std::string_view::npos;
        std::size_t star_text = 0;
        while (text_index < text.size()) {
            if (pattern_index < pattern.size()
                && (pattern[pattern_index] == '?' || pattern[pattern_index] == text[text_index])) {
                ++pattern_index;
                ++text_index;
            } else if (pattern_index < pattern.size() && pattern[pattern_index] == '*') {
                star = pattern_index++;
                star_text = text_index;
            } else if (star != std::string_view::npos) {
                pattern_index = star + 1;
                text_index = ++star_text;
            } else {
                return false;
            }
        }
        while (pattern_index < pattern.size() && pattern[pattern_index] == '*') {
            ++pattern_index;
        }
        return pattern_index == pattern.size();
    };

    std::uint64_t matches = 0;
    const auto emit = [&](SnapshotEntry entry) -> domain::Result<void> {
        if (options.entry_type && entry.type != *options.entry_type) {
            return {};
        }
        if (options.root && entry.root != *options.root) {
            return {};
        }
        if (options.root_label && entry.root_label != *options.root_label) {
            return {};
        }
        if (!options.path_prefix.empty()
            && entry.path != options.path_prefix
            && !(entry.path.starts_with(options.path_prefix)
                && entry.path.size() > options.path_prefix.size()
                && entry.path[options.path_prefix.size()] == '/')) {
            return {};
        }
        if (!options.glob.empty() && !glob_match(options.glob, entry.path)) {
            return {};
        }
        const auto accepted = sink(entry);
        if (!accepted) {
            return accepted;
        }
        ++matches;
        return {};
    };

    while (true) {
        auto record = reader->next();
        if (!record) {
            return std::unexpected(record.error());
        }
        if (!record->has_value()) {
            break;
        }
        if ((*record)->type == crypto::RecordType::directory) {
            const auto directory = repository::parse_directory(**record);
            if (!directory) {
                return std::unexpected(directory.error());
            }
            const auto root = std::ranges::find_if(selected->roots, [&](const repository::RootInfo& candidate) {
                return candidate.index == directory->root;
            });
            if (root == selected->roots.end()) {
                return std::unexpected(Error{ErrorCode::integrity, "directory references an unknown root"});
            }
            const auto emitted = emit(SnapshotEntry{
                "directory",
                directory->root,
                root->label,
                directory->path,
                0,
                directory->mtime_seconds,
                directory->mtime_nanoseconds,
                directory->mode,
                "",
            });
            if (!emitted) {
                return std::unexpected(emitted.error());
            }
        } else if ((*record)->type == crypto::RecordType::file_header) {
            const auto file = repository::parse_file_header(**record);
            if (!file) {
                return std::unexpected(file.error());
            }
            const auto root = std::ranges::find_if(selected->roots, [&](const repository::RootInfo& candidate) {
                return candidate.index == file->root;
            });
            if (root == selected->roots.end()) {
                return std::unexpected(Error{ErrorCode::integrity, "file references an unknown root"});
            }
            const auto emitted = emit(SnapshotEntry{
                "file",
                file->root,
                root->label,
                file->path,
                file->size,
                file->mtime_seconds,
                file->mtime_nanoseconds,
                file->mode,
                "",
            });
            if (!emitted) {
                return std::unexpected(emitted.error());
            }
        } else if ((*record)->type == crypto::RecordType::symlink) {
            const auto link = repository::parse_symlink(**record);
            if (!link) {
                return std::unexpected(link.error());
            }
            const auto root = std::ranges::find_if(selected->roots, [&](const repository::RootInfo& candidate) {
                return candidate.index == link->root;
            });
            if (root == selected->roots.end()) {
                return std::unexpected(Error{ErrorCode::integrity, "symlink references an unknown root"});
            }
            const auto emitted = emit(SnapshotEntry{
                "symlink",
                link->root,
                root->label,
                link->path,
                0,
                link->mtime_seconds,
                link->mtime_nanoseconds,
                link->mode,
                link->target,
            });
            if (!emitted) {
                return std::unexpected(emitted.error());
            }
        }
    }
    return BrowseReport{selected->context.generation, selected->status, matches};
}

}
