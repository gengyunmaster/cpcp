#pragma once

#include "crypto/secret.hpp"
#include "domain/result.hpp"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <vector>

namespace cpcp::application {

struct LifecycleReport {
    std::vector<std::filesystem::path> moved;
    std::vector<std::filesystem::path> deleted;
};

struct RetentionPolicy {
    std::optional<std::uint64_t> keep_last;
    std::optional<std::uint64_t> keep_daily;
    std::optional<std::uint64_t> keep_weekly;
    std::optional<std::uint64_t> keep_monthly;
};

struct RetentionEntry {
    std::uint64_t generation;
    std::int64_t created_seconds;
    bool complete;
};

struct RetentionReport {
    std::vector<std::uint64_t> kept;
    std::vector<std::uint64_t> retired;
    LifecycleReport changes;
};

domain::Result<std::vector<std::uint64_t>> select_retained_generations(
    const std::vector<RetentionEntry>& snapshots,
    const RetentionPolicy& policy
);

domain::Result<RetentionReport> prune_snapshots(
    const std::filesystem::path& repository,
    const crypto::SecretBytes& password,
    const RetentionPolicy& policy,
    bool dry_run,
    bool confirmed
);

domain::Result<LifecycleReport> forget_snapshot(
    const std::filesystem::path& repository,
    const crypto::SecretBytes& password,
    std::uint64_t generation,
    bool dry_run,
    bool confirmed
);
domain::Result<LifecycleReport> purge_quarantine(
    const std::filesystem::path& repository,
    const crypto::SecretBytes& password,
    std::chrono::seconds grace,
    bool dry_run,
    bool confirmed
);
domain::Result<LifecycleReport> collect_garbage(
    const std::filesystem::path& repository,
    const crypto::SecretBytes& password,
    std::chrono::seconds grace,
    bool dry_run,
    bool confirmed
);

}
