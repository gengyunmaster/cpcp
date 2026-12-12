#include "application/backup_service.hpp"
#include "application/repository_service.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

cpcp::crypto::SecretBytes password() {
    const std::string text = "password";
    cpcp::domain::Bytes bytes;
    for (const char value : text) {
        bytes.push_back(static_cast<std::byte>(static_cast<unsigned char>(value)));
    }
    return cpcp::crypto::SecretBytes::copy(bytes).value();
}

std::vector<std::string> repository_state(const std::filesystem::path& repository) {
    std::vector<std::string> result;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(repository)) {
        const auto size = entry.is_regular_file() ? entry.file_size() : 0;
        result.push_back(
            std::filesystem::relative(entry.path(), repository).generic_string()
            + ":" + std::to_string(static_cast<std::uint64_t>(size))
            + ":" + std::to_string(static_cast<std::int64_t>(entry.last_write_time().time_since_epoch().count()))
        );
    }
    std::ranges::sort(result);
    return result;
}

TEST_CASE("backup dry-run reads sources without changing the repository") {
    const auto root = std::filesystem::path(CPCP_TEST_TEMP_DIR) / "backup-dry-run-test";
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
    std::ofstream(source / "b.txt") << "new";

    const auto before = repository_state(repository);
    cpcp::application::BackupOptions options;
    options.dry_run = true;
    const auto plan = cpcp::application::backup_add(repository, password(), {source}, options).value();
    REQUIRE(plan.snapshot.status == "dry-run");
    REQUIRE(plan.snapshot.stats.files == 2);
    REQUIRE(plan.snapshot.stats.chunk_references == 2);
    REQUIRE(plan.snapshot.stats.new_chunks == 1);
    REQUIRE(plan.snapshot.stats.deduplicated_chunks == 1);
    REQUIRE(repository_state(repository) == before);
    const auto unlocked = cpcp::repository::load_config(repository, password()).value();
    REQUIRE(cpcp::repository::list_snapshots(repository, unlocked.config, unlocked.master_key).value().size() == 1);
    REQUIRE(cpcp::application::backup_status(repository, password()).value().empty());

    const auto self = cpcp::application::backup_add(repository, password(), {repository}, options);
    REQUIRE_FALSE(self);
    REQUIRE(self.error().code == cpcp::domain::ErrorCode::usage);
    const auto missing = cpcp::application::backup_add(repository, password(), {root / "missing"}, options);
    REQUIRE_FALSE(missing);
    REQUIRE(missing.error().code == cpcp::domain::ErrorCode::permanent_io);
    REQUIRE(repository_state(repository) == before);
    std::filesystem::remove_all(root);
}

TEST_CASE("backup dry-run counts duplicate missing chunks once") {
    const auto root = std::filesystem::path(CPCP_TEST_TEMP_DIR) / "backup-dry-run-duplicate-test";
    std::filesystem::remove_all(root);
    const auto repository = root / "repo";
    const auto source = root / "source";
    std::filesystem::create_directories(source);
    const std::string block(1024 * 1024, 'x');
    {
        std::ofstream first(source / "first.bin", std::ios::binary);
        first << block << block << "tail";
        std::ofstream second(source / "second.bin", std::ios::binary);
        second << block;
    }
    cpcp::repository::ConfigOptions config;
    config.kdf = {8192, 1};
    config.chunk_size = 1024 * 1024;
    REQUIRE(cpcp::application::initialize_repository(repository, password(), config));

    const auto before = repository_state(repository);
    cpcp::application::BackupOptions options;
    options.dry_run = true;
    const auto plan = cpcp::application::backup_add(repository, password(), {source}, options).value();
    REQUIRE(plan.snapshot.stats.files == 2);
    REQUIRE(plan.snapshot.stats.logical_bytes == 3 * block.size() + 4);
    REQUIRE(plan.snapshot.stats.chunk_references == 4);
    REQUIRE(plan.snapshot.stats.new_chunks == 2);
    REQUIRE(plan.snapshot.stats.deduplicated_chunks == 2);
    REQUIRE(repository_state(repository) == before);

    const auto published = cpcp::application::backup_add(repository, password(), {source}, {}).value();
    REQUIRE(published.snapshot.stats.chunk_references == plan.snapshot.stats.chunk_references);
    REQUIRE(published.snapshot.stats.new_chunks == plan.snapshot.stats.new_chunks);
    REQUIRE(published.snapshot.stats.deduplicated_chunks == plan.snapshot.stats.deduplicated_chunks);
    std::filesystem::remove_all(root);
}

}
