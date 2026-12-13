#include "application/backup_service.hpp"
#include "application/lifecycle_service.hpp"
#include "application/repository_service.hpp"
#include "application/inspection_service.hpp"
#include "application/recovery_service.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>

namespace {

cpcp::crypto::SecretBytes password() {
    const std::string text = "password";
    cpcp::domain::Bytes bytes;
    for (const char value : text) {
        bytes.push_back(static_cast<std::byte>(static_cast<unsigned char>(value)));
    }
    return cpcp::crypto::SecretBytes::copy(bytes).value();
}

std::int64_t utc_day(int year, unsigned int month, unsigned int day) {
    const std::chrono::year_month_day date{
        std::chrono::year{year},
        std::chrono::month{month},
        std::chrono::day{day},
    };
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::sys_days{date}.time_since_epoch()
    ).count();
}

TEST_CASE("snapshot retirement and two-phase garbage collection preserve reachability") {
    const auto root = std::filesystem::path(CPCP_TEST_TEMP_DIR) / "lifecycle-test";
    std::filesystem::remove_all(root);
    const auto repository = root / "repo";
    const auto source = root / "source";
    std::filesystem::create_directories(source);
    {
        std::ofstream(source / "a.txt") << "hello";
    }
    cpcp::repository::ConfigOptions config;
    config.kdf = {8192, 1};
    config.chunk_size = 1024 * 1024;
    REQUIRE(cpcp::application::initialize_repository(repository, password(), config));
    REQUIRE(cpcp::application::backup_add(repository, password(), {source}, {}));
    REQUIRE(cpcp::application::backup_add(repository, password(), {source}, {}));

    REQUIRE_FALSE(cpcp::application::forget_snapshot(repository, password(), 1, false, false));
    const auto planned = cpcp::application::forget_snapshot(repository, password(), 1, true, false).value();
    REQUIRE(planned.moved.size() == 2);
    const auto unlocked = cpcp::repository::load_config(repository, password()).value();
    REQUIRE(cpcp::repository::list_snapshots(repository, unlocked.config, unlocked.master_key).value().size() == 2);
    REQUIRE(cpcp::application::forget_snapshot(repository, password(), 1, false, true));
    const auto active = cpcp::repository::list_snapshots(repository, unlocked.config, unlocked.master_key);
    if (!active) {
        INFO(active.error().message);
    }
    REQUIRE(active.has_value());
    REQUIRE(active->size() == 1);
    REQUIRE(cpcp::application::purge_quarantine(repository, password(), std::chrono::seconds(0), false, true));

    auto gc = cpcp::application::collect_garbage(repository, password(), std::chrono::hours(24), false, true).value();
    REQUIRE(gc.moved.empty());
    REQUIRE(cpcp::application::forget_snapshot(repository, password(), 2, false, true));
    REQUIRE(cpcp::application::purge_quarantine(repository, password(), std::chrono::seconds(0), false, true));
    gc = cpcp::application::collect_garbage(repository, password(), std::chrono::hours(24), false, true).value();
    REQUIRE(gc.moved.size() == 1);
    REQUIRE(cpcp::application::repository_statistics(repository, password()).value().chunk_objects == 0);
    REQUIRE(cpcp::repository::list_snapshots(repository, unlocked.config, unlocked.master_key).value().empty());

    const auto dry = cpcp::application::collect_garbage(repository, password(), std::chrono::seconds(0), true, false).value();
    REQUIRE(dry.deleted.size() == 5);
    REQUIRE(cpcp::application::repository_statistics(repository, password()).value().trash_files == 5);
    const auto deleted = cpcp::application::collect_garbage(repository, password(), std::chrono::seconds(0), false, true).value();
    REQUIRE(deleted.deleted.size() == 5);
    REQUIRE(cpcp::application::repository_statistics(repository, password()).value().trash_files == 0);
    std::filesystem::remove_all(root);
}

TEST_CASE("garbage collection removes nested expired trash safely") {
    const auto root = std::filesystem::path(CPCP_TEST_TEMP_DIR) / "lifecycle-nested-trash-test";
    std::filesystem::remove_all(root);
    const auto repository = root / "repo";
    cpcp::repository::ConfigOptions config;
    config.kdf = {8192, 1};
    config.chunk_size = 1024 * 1024;
    REQUIRE(cpcp::application::initialize_repository(repository, password(), config));
    const auto nested = repository / "trash" / "nested" / "child";
    std::filesystem::create_directories(nested);
    std::ofstream(nested / "old.bin") << "old";

    const auto collected = cpcp::application::collect_garbage(
        repository,
        password(),
        std::chrono::seconds(0),
        false,
        true
    ).value();

    REQUIRE(collected.deleted.size() == 1);
    REQUIRE(std::filesystem::is_directory(repository / "trash"));
    REQUIRE(std::filesystem::is_empty(repository / "trash"));
    std::filesystem::remove_all(root);
}

TEST_CASE("quarantine and incomplete sessions block garbage collection") {
    const auto root = std::filesystem::path(CPCP_TEST_TEMP_DIR) / "lifecycle-blocked-test";
    std::filesystem::remove_all(root);
    const auto repository = root / "repo";
    const auto source = root / "source";
    std::filesystem::create_directories(source);
    std::ofstream(source / "a.txt") << "hello";
    cpcp::repository::ConfigOptions config;
    config.kdf = {8192, 1};
    config.chunk_size = 1024 * 1024;
    REQUIRE(cpcp::application::initialize_repository(repository, password(), config));
    REQUIRE(cpcp::application::backup_add(repository, password(), {source}, {}));
    {
        std::ofstream(repository / "quarantine" / "damage.bin") << "damaged";
    }
    REQUIRE_FALSE(cpcp::application::collect_garbage(repository, password(), std::chrono::seconds(0), true, false));
    REQUIRE(cpcp::application::purge_quarantine(repository, password(), std::chrono::seconds(0), false, true));
    REQUIRE(cpcp::application::collect_garbage(repository, password(), std::chrono::seconds(0), true, false));

    cpcp::application::BackupOptions options;
    options.interrupt_after_chunks_for_testing = 1;
    options.no_parent = true;
    REQUIRE_FALSE(cpcp::application::backup_add(repository, password(), {source}, options));
    REQUIRE_FALSE(cpcp::application::collect_garbage(repository, password(), std::chrono::seconds(0), true, false));
    const auto sessions = cpcp::application::backup_status(repository, password()).value();
    REQUIRE(sessions.size() == 1);
    REQUIRE(cpcp::application::backup_discard(repository, password(), sessions[0].session_uuid, true));
    std::filesystem::remove_all(root);
}

TEST_CASE("grace periods start when objects enter quarantine and trash") {
    const auto root = std::filesystem::path(CPCP_TEST_TEMP_DIR) / "lifecycle-grace-start-test";
    std::filesystem::remove_all(root);
    const auto repository = root / "repo";
    const auto source = root / "source";
    std::filesystem::create_directories(source);
    std::ofstream(source / "a.txt") << "hello";
    cpcp::repository::ConfigOptions config;
    config.kdf = {8192, 1};
    config.chunk_size = 1024 * 1024;
    REQUIRE(cpcp::application::initialize_repository(repository, password(), config));
    const auto backup = cpcp::application::backup_add(repository, password(), {source}, {}).value();

    const auto old = std::filesystem::file_time_type::clock::now() - std::chrono::hours(72);
    std::optional<std::filesystem::path> chunk;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(repository / "chunks")) {
        if (entry.is_regular_file()) {
            chunk = entry.path();
            std::filesystem::last_write_time(entry.path(), old);
        }
    }
    REQUIRE(chunk.has_value());
    for (const auto& entry : std::filesystem::directory_iterator(repository / "snapshots")) {
        std::filesystem::last_write_time(entry.path(), old);
    }

    const auto id = cpcp::crypto::digest_from_hex(chunk->filename().string()).value();
    REQUIRE(cpcp::application::quarantine_chunk(repository, password(), id, false));
    const auto quarantined = cpcp::application::purge_quarantine(
        repository,
        password(),
        std::chrono::hours(24),
        true,
        false
    ).value();
    REQUIRE(quarantined.deleted.empty());
    REQUIRE(cpcp::application::purge_quarantine(
        repository,
        password(),
        std::chrono::hours(24),
        false,
        true
    ).value().deleted.empty());
    REQUIRE(cpcp::application::purge_quarantine(
        repository,
        password(),
        std::chrono::seconds(0),
        false,
        true
    ).value().deleted.size() == 2);

    REQUIRE(cpcp::application::forget_snapshot(
        repository,
        password(),
        backup.snapshot.context.generation,
        false,
        true
    ));
    REQUIRE(cpcp::application::purge_quarantine(
        repository,
        password(),
        std::chrono::seconds(0),
        false,
        true
    ));
    const auto retained = cpcp::application::collect_garbage(
        repository,
        password(),
        std::chrono::hours(24),
        false,
        true
    ).value();
    REQUIRE(retained.deleted.empty());
    REQUIRE(cpcp::application::repository_statistics(repository, password()).value().trash_files == 2);
    REQUIRE(cpcp::application::collect_garbage(
        repository,
        password(),
        std::chrono::seconds(0),
        false,
        true
    ).value().deleted.size() == 2);
    std::filesystem::remove_all(root);
}

TEST_CASE("retention selection combines count and UTC calendar buckets safely") {
    const std::vector<cpcp::application::RetentionEntry> entries{
        {1, utc_day(2025, 12, 31), true},
        {2, utc_day(2026, 1, 1), true},
        {3, utc_day(2026, 1, 5), true},
        {4, utc_day(2026, 1, 12), true},
        {5, utc_day(2026, 2, 1), false},
    };
    cpcp::application::RetentionPolicy policy;
    policy.keep_last = 1;
    REQUIRE(cpcp::application::select_retained_generations(entries, policy).value()
        == std::vector<std::uint64_t>{4, 5});

    policy = {};
    policy.keep_daily = 3;
    REQUIRE(cpcp::application::select_retained_generations(entries, policy).value()
        == std::vector<std::uint64_t>{3, 4, 5});

    policy = {};
    policy.keep_weekly = 2;
    REQUIRE(cpcp::application::select_retained_generations(entries, policy).value()
        == std::vector<std::uint64_t>{4, 5});

    policy = {};
    policy.keep_monthly = 2;
    REQUIRE(cpcp::application::select_retained_generations(entries, policy).value()
        == std::vector<std::uint64_t>{4, 5});

    policy = {};
    policy.keep_last = 0;
    REQUIRE(cpcp::application::select_retained_generations(entries, policy).value()
        == std::vector<std::uint64_t>{4, 5});
    REQUIRE_FALSE(cpcp::application::select_retained_generations(entries, {}));

    const std::vector<cpcp::application::RetentionEntry> same_day{
        {1, utc_day(2026, 1, 1), true},
        {2, utc_day(2026, 1, 1), true},
        {3, utc_day(2026, 1, 2), true},
    };
    policy = {};
    policy.keep_daily = 2;
    REQUIRE(cpcp::application::select_retained_generations(same_day, policy).value()
        == std::vector<std::uint64_t>{2, 3});
}

TEST_CASE("retention pruning is confirmed, non-destructive, and session aware") {
    const auto root = std::filesystem::path(CPCP_TEST_TEMP_DIR) / "retention-pruning-test";
    std::filesystem::remove_all(root);
    const auto repository = root / "repo";
    const auto source = root / "source";
    std::filesystem::create_directories(source);
    std::ofstream(source / "a.txt") << "first";
    cpcp::repository::ConfigOptions config;
    config.kdf = {8192, 1};
    config.chunk_size = 1024 * 1024;
    REQUIRE(cpcp::application::initialize_repository(repository, password(), config));
    REQUIRE(cpcp::application::backup_add(repository, password(), {source}, {}));
    std::ofstream(source / "a.txt") << "second";
    REQUIRE(cpcp::application::backup_add(repository, password(), {source}, {}));
    std::ofstream(source / "a.txt") << "third";
    REQUIRE(cpcp::application::backup_add(repository, password(), {source}, {}));

    cpcp::application::RetentionPolicy policy;
    policy.keep_last = 2;
    const auto planned = cpcp::application::prune_snapshots(
        repository, password(), policy, true, false
    ).value();
    REQUIRE(planned.kept == std::vector<std::uint64_t>{2, 3});
    REQUIRE(planned.retired == std::vector<std::uint64_t>{1});
    const auto unlocked = cpcp::repository::load_config(repository, password()).value();
    REQUIRE(cpcp::repository::list_snapshots(
        repository, unlocked.config, unlocked.master_key
    ).value().size() == 3);
    REQUIRE_FALSE(cpcp::application::prune_snapshots(
        repository, password(), policy, false, false
    ));

    const auto applied = cpcp::application::prune_snapshots(
        repository, password(), policy, false, true
    ).value();
    REQUIRE(applied.retired == std::vector<std::uint64_t>{1});
    REQUIRE(applied.changes.moved.size() == 2);
    REQUIRE(cpcp::repository::list_snapshots(
        repository, unlocked.config, unlocked.master_key
    ).value().size() == 2);
    cpcp::application::RestoreOptions restore;
    restore.destination = root / "restored";
    REQUIRE(cpcp::application::restore_snapshot(repository, password(), 2, restore));
    std::ifstream restored(root / "restored" / "source" / "a.txt");
    std::string contents;
    restored >> contents;
    restored.close();
    REQUIRE(contents == "second");

    cpcp::application::BackupOptions interrupted;
    interrupted.interrupt_after_chunks_for_testing = 1;
    interrupted.no_parent = true;
    REQUIRE_FALSE(cpcp::application::backup_add(repository, password(), {source}, interrupted));
    REQUIRE_FALSE(cpcp::application::prune_snapshots(
        repository, password(), policy, true, false
    ));
    const auto sessions = cpcp::application::backup_status(repository, password()).value();
    REQUIRE(sessions.size() == 1);
    REQUIRE(cpcp::application::backup_discard(repository, password(), sessions[0].session_uuid, true));
    std::filesystem::remove_all(root);
}

}
