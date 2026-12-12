#include "application/lifecycle_service.hpp"

#include "application/inspection_service.hpp"
#include "platform/lock.hpp"
#include "repository/chunk_store.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <optional>
#include <set>
#include <system_error>

namespace cpcp::application {

using domain::Error;
using domain::ErrorCode;

namespace {

domain::Result<void> write_retirement_record(
    const std::filesystem::path& repository,
    const crypto::SecureKey& master,
    std::uint64_t generation
) {
    const auto key = crypto::derive_key(master, crypto::KeyPurpose::configuration_authentication);
    if (!key) {
        return std::unexpected(key.error());
    }
    const nlohmann::json record{
        {"schema", "cpcp.maintenance.v1"},
        {"type", "snapshot-retirement"},
        {"id", std::to_string(generation)},
        {"state", "retiring"},
    };
    const auto text = record.dump();
    const auto view = std::as_bytes(std::span(text));
    const auto tag = crypto::compute_hmac_sha256(*key, domain::Bytes(view.begin(), view.end()));
    if (!tag) {
        return std::unexpected(tag.error());
    }
    nlohmann::json authenticated = record;
    authenticated["authentication_tag"] = crypto::to_hex(*tag);
    const auto path = repository / "quarantine"
        / ("retirement-" + std::to_string(generation) + "-" + domain::hex_encode(crypto::random_uuid()) + ".json");
    auto file = platform::BinaryFile::create_new(path);
    if (!file) {
        return std::unexpected(file.error());
    }
    const auto serialized = authenticated.dump(2) + '\n';
    const auto bytes = std::as_bytes(std::span(serialized));
    auto result = file->write_all(bytes);
    if (!result) {
        return result;
    }
    result = file->flush();
    if (!result) {
        return result;
    }
    result = file->close();
    if (!result) {
        return result;
    }
    return platform::sync_directory(path.parent_path());
}

std::filesystem::path find_generation(
    const std::filesystem::path& directory,
    std::uint64_t generation,
    const std::string& extension
) {
    const auto prefix = repository::snapshot_basename(generation, domain::Uuid{}).substr(0, 16) + "-";
    std::optional<std::filesystem::path> found;
    for (const auto& entry : std::filesystem::directory_iterator(directory)) {
        if (entry.path().extension() == extension
            && entry.path().filename().string().starts_with(prefix)) {
            if (found) {
                throw std::invalid_argument("snapshot generation is ambiguous");
            }
            const auto status = entry.symlink_status();
            if (!std::filesystem::is_regular_file(status) || std::filesystem::is_symlink(status)) {
                throw std::invalid_argument("snapshot object is not a regular non-symlink file");
            }
            found = entry.path();
        }
    }
    if (found) {
        return *found;
    }
    throw std::invalid_argument("snapshot generation was not found");
}

std::vector<std::filesystem::path> regular_files(const std::filesystem::path& root) {
    std::vector<std::filesystem::path> files;
    std::error_code error;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(root, error)) {
        if (entry.is_regular_file()) {
            files.push_back(entry.path());
        }
    }
    if (error) {
        throw std::system_error(error);
    }
    std::ranges::sort(files);
    return files;
}

bool expired(const std::filesystem::path& path, std::chrono::seconds grace) {
    const auto modified = std::filesystem::last_write_time(path);
    return std::filesystem::file_time_type::clock::now() - modified >= grace;
}

domain::Result<void> move_object(
    const std::filesystem::path& source,
    const std::filesystem::path& target
) {
    const auto moved = platform::publish_no_replace(source, target);
    if (!moved) {
        return moved;
    }
    auto synced = platform::sync_directory(source.parent_path());
    if (!synced) {
        return synced;
    }
    return platform::sync_directory(target.parent_path());
}

domain::Result<LifecycleReport> delete_expired(
    const std::filesystem::path& root,
    std::chrono::seconds grace,
    bool dry_run
) {
    LifecycleReport report;
    std::set<std::filesystem::path> affected_directories;
    for (const auto& path : regular_files(root)) {
        if (!expired(path, grace)) {
            continue;
        }
        report.deleted.push_back(path);
        if (!dry_run) {
            std::error_code error;
            const auto removed = std::filesystem::remove(path, error);
            if (error || !removed) {
                return std::unexpected(Error{ErrorCode::permanent_io, "could not delete expired object: " + path.string()});
            }
            affected_directories.insert(path.parent_path());
        }
    }
    if (!dry_run) {
        std::vector<std::filesystem::path> directories;
        std::error_code error;
        std::filesystem::recursive_directory_iterator iterator(root, error);
        const auto end = std::filesystem::recursive_directory_iterator();
        while (!error && iterator != end) {
            if (iterator->is_directory()) {
                directories.push_back(iterator->path());
            }
            iterator.increment(error);
        }
        if (error) {
            return std::unexpected(Error{ErrorCode::permanent_io, error.message()});
        }
        std::ranges::sort(directories, [](const auto& left, const auto& right) {
            return left.native().size() > right.native().size();
        });
        for (const auto& directory : directories) {
            std::filesystem::remove(directory, error);
            if (error) {
                return std::unexpected(Error{ErrorCode::permanent_io, error.message()});
            }
            affected_directories.insert(directory.parent_path());
        }
        affected_directories.insert(root);
        for (const auto& directory : affected_directories) {
            if (!std::filesystem::is_directory(directory)) {
                continue;
            }
            const auto synced = platform::sync_directory(directory);
            if (!synced) {
                return std::unexpected(synced.error());
            }
        }
    }
    return report;
}

enum class RetentionBucket {
    daily,
    weekly,
    monthly,
};

std::int64_t retention_bucket(std::int64_t seconds, RetentionBucket kind) {
    const auto time = std::chrono::sys_time<std::chrono::seconds>{std::chrono::seconds{seconds}};
    const auto days = std::chrono::floor<std::chrono::days>(time);
    if (kind == RetentionBucket::daily) {
        return days.time_since_epoch().count();
    }
    if (kind == RetentionBucket::weekly) {
        const auto weekday = std::chrono::weekday(days);
        const auto since_monday = std::chrono::days{(weekday.c_encoding() + 6U) % 7U};
        return (days - since_monday).time_since_epoch().count();
    }
    const std::chrono::year_month_day date(days);
    const std::chrono::year_month month{date.year(), date.month()};
    return static_cast<std::int64_t>(static_cast<int>(month.year())) * 12
        + static_cast<std::uint32_t>(month.month()) - 1;
}

void keep_time_buckets(
    const std::vector<RetentionEntry>& entries,
    std::optional<std::uint64_t> count,
    RetentionBucket kind,
    std::set<std::uint64_t>& kept
) {
    if (!count) {
        return;
    }
    std::map<std::int64_t, std::uint64_t> newest;
    for (const auto& entry : entries) {
        const auto bucket = retention_bucket(entry.created_seconds, kind);
        auto& selected = newest[bucket];
        selected = std::max(selected, entry.generation);
    }
    std::uint64_t remaining = *count;
    for (auto iterator = newest.rbegin(); iterator != newest.rend() && remaining != 0; ++iterator) {
        kept.insert(iterator->second);
        --remaining;
    }
}

}

domain::Result<std::vector<std::uint64_t>> select_retained_generations(
    const std::vector<RetentionEntry>& snapshots,
    const RetentionPolicy& policy
) {
    if (!policy.keep_last && !policy.keep_daily && !policy.keep_weekly && !policy.keep_monthly) {
        return std::unexpected(Error{ErrorCode::usage, "at least one retention rule is required"});
    }
    auto entries = snapshots;
    std::ranges::sort(entries, [](const auto& left, const auto& right) {
        return left.generation < right.generation;
    });
    std::set<std::uint64_t> kept;
    if (!entries.empty()) {
        kept.insert(entries.back().generation);
        const auto latest_complete = std::ranges::find_if(entries | std::views::reverse, [](const auto& entry) {
            return entry.complete;
        });
        if (latest_complete != entries.rend()) {
            kept.insert(latest_complete->generation);
        }
    }
    if (policy.keep_last) {
        std::size_t count = entries.size();
        if (*policy.keep_last < count) {
            count = static_cast<std::size_t>(*policy.keep_last);
        }
        for (std::size_t index = entries.size() - count; index < entries.size(); ++index) {
            kept.insert(entries[index].generation);
        }
    }
    keep_time_buckets(entries, policy.keep_daily, RetentionBucket::daily, kept);
    keep_time_buckets(entries, policy.keep_weekly, RetentionBucket::weekly, kept);
    keep_time_buckets(entries, policy.keep_monthly, RetentionBucket::monthly, kept);
    return std::vector<std::uint64_t>(kept.begin(), kept.end());
}

namespace {

domain::Result<LifecycleReport> retire_snapshot_pair(
    const std::filesystem::path& repository,
    const crypto::SecureKey& master,
    std::uint64_t generation,
    bool dry_run
) {
    LifecycleReport report;
    try {
        const auto locate = [&](const std::string& extension) {
            try {
                return find_generation(repository / "snapshots", generation, extension);
            } catch (const std::exception&) {
                return find_generation(repository / "trash", generation, extension);
            }
        };
        const auto summary = locate(".summary");
        const auto main = locate(".snap");
        const auto identity = summary.stem().string();
        if (identity != main.stem().string() || identity.size() != 49
            || !domain::hex_decode<16>(identity.substr(17))) {
            return std::unexpected(Error{ErrorCode::integrity, "snapshot retirement pair has inconsistent identities"});
        }
        const auto summary_target = repository / "trash" / summary.filename();
        const auto main_target = repository / "trash" / main.filename();
        if (!dry_run && (summary != summary_target || main != main_target)) {
            const auto recorded = write_retirement_record(repository, master, generation);
            if (!recorded) {
                return std::unexpected(recorded.error());
            }
        }
        if (!dry_run && summary != summary_target) {
            auto moved = move_object(summary, summary_target);
            if (!moved) {
                return std::unexpected(moved.error());
            }
        }
        if (!dry_run && main != main_target) {
            const auto moved = move_object(main, main_target);
            if (!moved) {
                return std::unexpected(moved.error());
            }
        }
        report.moved = {summary_target, main_target};
        return report;
    } catch (const std::exception& error) {
        return std::unexpected(Error{ErrorCode::permanent_io, error.what()});
    }
}

}

domain::Result<LifecycleReport> forget_snapshot(
    const std::filesystem::path& repository,
    const crypto::SecretBytes& password,
    std::uint64_t generation,
    bool dry_run,
    bool confirmed
) {
    if (!dry_run && !confirmed) {
        return std::unexpected(Error{ErrorCode::usage, "forgetting a snapshot requires --yes"});
    }
    const auto locks = platform::RepositoryLocks::maintenance(repository);
    if (!locks) {
        return std::unexpected(locks.error());
    }
    const auto unlocked = repository::load_config(repository, password);
    if (!unlocked) {
        return std::unexpected(unlocked.error());
    }
    return retire_snapshot_pair(repository, unlocked->master_key, generation, dry_run);
}

domain::Result<RetentionReport> prune_snapshots(
    const std::filesystem::path& repository,
    const crypto::SecretBytes& password,
    const RetentionPolicy& policy,
    bool dry_run,
    bool confirmed
) {
    if (!dry_run && !confirmed) {
        return std::unexpected(Error{ErrorCode::usage, "snapshot pruning requires --yes"});
    }
    const auto locks = platform::RepositoryLocks::maintenance(repository);
    if (!locks) {
        return std::unexpected(locks.error());
    }
    const auto unlocked = repository::load_config(repository, password);
    if (!unlocked) {
        return std::unexpected(unlocked.error());
    }
    if (!regular_files(repository / "sessions").empty()) {
        return std::unexpected(Error{ErrorCode::conflict, "active or incomplete sessions block snapshot pruning"});
    }
    const auto summaries = repository::list_snapshots(repository, unlocked->config, unlocked->master_key);
    if (!summaries) {
        return std::unexpected(summaries.error());
    }
    std::vector<RetentionEntry> entries;
    entries.reserve(summaries->size());
    for (const auto& summary : *summaries) {
        entries.push_back({
            summary.context.generation,
            summary.created_seconds,
            summary.status == "complete",
        });
    }
    const auto selected = select_retained_generations(entries, policy);
    if (!selected) {
        return std::unexpected(selected.error());
    }
    const std::set<std::uint64_t> kept(selected->begin(), selected->end());
    RetentionReport report;
    report.kept = *selected;
    for (const auto& summary : *summaries) {
        if (!kept.contains(summary.context.generation)) {
            report.retired.push_back(summary.context.generation);
        }
    }
    if (!dry_run) {
        for (const auto generation : report.retired) {
            auto retired = retire_snapshot_pair(repository, unlocked->master_key, generation, false);
            if (!retired) {
                return std::unexpected(retired.error());
            }
            report.changes.moved.insert(
                report.changes.moved.end(),
                retired->moved.begin(),
                retired->moved.end()
            );
        }
    }
    return report;
}

domain::Result<LifecycleReport> purge_quarantine(
    const std::filesystem::path& repository,
    const crypto::SecretBytes& password,
    std::chrono::seconds grace,
    bool dry_run,
    bool confirmed
) {
    if (grace.count() < 0 || (!dry_run && !confirmed)) {
        return std::unexpected(Error{ErrorCode::usage, "quarantine purge requires a nonnegative grace period and --yes"});
    }
    const auto locks = platform::RepositoryLocks::maintenance(repository);
    if (!locks) {
        return std::unexpected(locks.error());
    }
    const auto unlocked = repository::load_config(repository, password);
    if (!unlocked) {
        return std::unexpected(unlocked.error());
    }
    return delete_expired(repository / "quarantine", grace, dry_run);
}

domain::Result<LifecycleReport> collect_garbage(
    const std::filesystem::path& repository,
    const crypto::SecretBytes& password,
    std::chrono::seconds grace,
    bool dry_run,
    bool confirmed
) {
    if (grace.count() < 0 || (!dry_run && !confirmed)) {
        return std::unexpected(Error{ErrorCode::usage, "garbage collection requires a nonnegative grace period and --yes"});
    }
    const auto locks = platform::RepositoryLocks::maintenance(repository);
    if (!locks) {
        return std::unexpected(locks.error());
    }
    const auto unlocked = repository::load_config(repository, password);
    if (!unlocked) {
        return std::unexpected(unlocked.error());
    }
    try {
        if (!regular_files(repository / "quarantine").empty()) {
            return std::unexpected(Error{ErrorCode::conflict, "quarantine must be empty before garbage collection"});
        }
        if (!regular_files(repository / "sessions").empty()) {
            return std::unexpected(Error{ErrorCode::conflict, "active or incomplete sessions block garbage collection"});
        }
        const auto summaries = repository::list_snapshots(repository, unlocked->config, unlocked->master_key);
        if (!summaries) {
            return std::unexpected(summaries.error());
        }
        auto store = repository::ChunkStore::create(repository, unlocked->config, unlocked->master_key);
        if (!store) {
            return std::unexpected(store.error());
        }
        std::set<std::string> reachable;
        for (const auto& summary : *summaries) {
            const auto verified = verify_snapshot_manifest(repository, unlocked->config, unlocked->master_key, summary, *store, false);
            if (!verified) {
                return std::unexpected(verified.error());
            }
            auto reader = repository::SnapshotReader::open(repository, unlocked->config, unlocked->master_key, summary);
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
                if ((*record)->type != crypto::RecordType::chunk_batch) {
                    continue;
                }
                const auto batch = repository::parse_chunk_batch(**record);
                if (!batch) {
                    return std::unexpected(batch.error());
                }
                for (const auto& chunk : batch->chunks) {
                    reachable.insert(crypto::to_hex(chunk.chunk_id));
                }
            }
        }

        auto report = delete_expired(repository / "trash", grace, dry_run);
        if (!report) {
            return std::unexpected(report.error());
        }
        for (const auto& path : regular_files(repository / "chunks")) {
            const auto id = path.filename().string();
            if (reachable.contains(id)) {
                continue;
            }
            const auto target = repository / "trash" / ("chunk-" + id);
            report->moved.push_back(target);
            if (!dry_run) {
                const auto moved = move_object(path, target);
                if (!moved) {
                    return std::unexpected(moved.error());
                }
            }
        }
        return std::move(*report);
    } catch (const std::exception& error) {
        return std::unexpected(Error{ErrorCode::permanent_io, error.what()});
    }
}

}
