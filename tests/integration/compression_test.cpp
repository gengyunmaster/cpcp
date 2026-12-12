#include "application/backup_service.hpp"
#include "application/inspection_service.hpp"
#include "application/repository_service.hpp"
#include "repository/journal.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

class Fixture {
public:
    explicit Fixture(const std::string& name)
        : root(std::filesystem::path(CPCP_TEST_TEMP_DIR) / name),
          repository(root / "repo"),
          source(root / "source") {
        std::filesystem::remove_all(root);
        std::filesystem::create_directories(source);
        cpcp::repository::ConfigOptions config;
        config.kdf = {8192, 1};
        config.chunk_size = 1024 * 1024;
        REQUIRE(cpcp::application::initialize_repository(
            repository,
            password(),
            config
        ));
    }

    ~Fixture() {
        std::filesystem::remove_all(root);
    }

    std::filesystem::path root;
    std::filesystem::path repository;
    std::filesystem::path source;

    static cpcp::crypto::SecretBytes password() {
        const std::string text = "password";
        return cpcp::crypto::SecretBytes::copy(std::as_bytes(std::span(text))).value();
    }
};

void write_file(const std::filesystem::path& path, const std::string& content) {
    std::filesystem::create_directories(path.parent_path());
    std::ofstream output(path, std::ios::binary);
    output.write(content.data(), static_cast<std::streamsize>(content.size()));
}

std::string read_file(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(input), {});
}

std::filesystem::path chunk_path(
    const std::filesystem::path& repository,
    const std::string& content
) {
    const auto unlocked = cpcp::repository::load_config(repository, Fixture::password()).value();
    const auto id_key = cpcp::crypto::derive_key(
        unlocked.master_key,
        cpcp::crypto::KeyPurpose::content_id
    ).value();
    const auto id = cpcp::crypto::compute_chunk_id(
        id_key,
        std::as_bytes(std::span(content))
    ).value();
    const auto hex = cpcp::crypto::to_hex(id);
    return repository / "chunks" / hex.substr(0, 2) / hex.substr(2, 2) / hex;
}

std::uint16_t chunk_encoding(
    const std::filesystem::path& repository,
    const std::string& content
) {
    std::ifstream input(chunk_path(repository, content), std::ios::binary);
    std::array<char, 8> prefix{};
    input.read(prefix.data(), static_cast<std::streamsize>(prefix.size()));
    if (!input) {
        throw std::runtime_error("could not read a chunk envelope in the compression test");
    }
    return static_cast<std::uint16_t>(cpcp::domain::read_le(
        std::as_bytes(std::span(prefix)).subspan(6, 2),
        2
    ).value());
}

cpcp::crypto::Digest snapshot_file_id(
    const std::filesystem::path& repository,
    std::uint64_t generation,
    const std::string& path
) {
    const auto unlocked = cpcp::repository::load_config(repository, Fixture::password()).value();
    const auto summaries = cpcp::repository::list_snapshots(
        repository,
        unlocked.config,
        unlocked.master_key
    ).value();
    const auto summary = std::ranges::find_if(summaries, [&](const auto& candidate) {
        return candidate.context.generation == generation;
    });
    if (summary == summaries.end()) {
        throw std::runtime_error("snapshot is missing in the compression test");
    }
    auto reader = cpcp::repository::SnapshotReader::open(
        repository,
        unlocked.config,
        unlocked.master_key,
        *summary
    ).value();
    while (true) {
        auto record = reader.next().value();
        if (!record) {
            break;
        }
        if (record->type == cpcp::crypto::RecordType::file_header) {
            const auto file = cpcp::repository::parse_file_header(*record).value();
            if (file.path == path) {
                return file.file_id;
            }
        }
    }
    throw std::runtime_error("file is missing in the compression test");
}

void verify(const std::filesystem::path& repository) {
    REQUIRE(cpcp::application::verify_repository(
        repository,
        Fixture::password(),
        cpcp::application::VerifyOptions{true, false}
    ));
}

cpcp::application::RestoreOptions restore_options(const std::filesystem::path& destination) {
    cpcp::application::RestoreOptions options;
    options.destination = destination;
    return options;
}

TEST_CASE("compression levels and disabled compression preserve deduplication") {
    Fixture fixture("compression-deduplication");
    const std::string content(256 * 1024, 'a');
    write_file(fixture.source / "note.txt", content);

    const auto first = cpcp::application::backup_add(
        fixture.repository,
        Fixture::password(),
        {fixture.source},
        {}
    ).value().snapshot;
    REQUIRE(first.compression.mode == cpcp::domain::CompressionMode::automatic);
    REQUIRE(first.compression.level == cpcp::domain::default_compression_level);
    REQUIRE(chunk_encoding(fixture.repository, content) == 1);
    const auto initial_id = snapshot_file_id(fixture.repository, 1, "note.txt");
    const auto initial_size = std::filesystem::file_size(chunk_path(fixture.repository, content));

    cpcp::application::BackupOptions lower;
    lower.compression.level = 3;
    lower.full_source_read = true;
    const auto second = cpcp::application::backup_add(
        fixture.repository,
        Fixture::password(),
        {fixture.source},
        lower
    ).value().snapshot;
    REQUIRE(second.stats.new_chunks == 0);
    REQUIRE(snapshot_file_id(fixture.repository, 2, "note.txt") == initial_id);

    cpcp::application::BackupOptions disabled;
    disabled.compression.mode = cpcp::domain::CompressionMode::off;
    disabled.full_source_read = true;
    const auto third = cpcp::application::backup_add(
        fixture.repository,
        Fixture::password(),
        {fixture.source},
        disabled
    ).value().snapshot;
    REQUIRE(third.stats.new_chunks == 0);
    REQUIRE(snapshot_file_id(fixture.repository, 3, "note.txt") == initial_id);
    REQUIRE(chunk_encoding(fixture.repository, content) == 1);
    REQUIRE(std::filesystem::file_size(chunk_path(fixture.repository, content)) == initial_size);

    const auto destination = fixture.root / "restored";
    REQUIRE(cpcp::application::restore_snapshot(
        fixture.repository,
        Fixture::password(),
        3,
        restore_options(destination)
    ));
    REQUIRE(read_file(destination / "source" / "note.txt") == content);
    verify(fixture.repository);
}

TEST_CASE("ordered path rules select compression with an authenticated policy") {
    Fixture fixture("compression-path-rules");
    const std::string note(2 * 1024 * 1024 + 17, 'n');
    const std::string archive(64 * 1024, 'z');
    const std::string priority(64 * 1024, 'p');
    const std::string fallback(64 * 1024, 'd');
    write_file(fixture.source / "docs" / "note.txt", note);
    write_file(fixture.source / "archive.zip", archive);
    write_file(fixture.source / "priority.bin", priority);
    write_file(fixture.source / "fallback.dat", fallback);

    cpcp::application::BackupOptions options;
    options.jobs = 2;
    options.compression.level = 3;
    options.compression_rules = {
        {"^docs/.*\\.txt$", {cpcp::domain::CompressionMode::automatic, 22}},
        {"\\.zip$", {cpcp::domain::CompressionMode::off, 22}},
        {"\\.bin$", {cpcp::domain::CompressionMode::off, 22}},
        {".*\\.bin$", {cpcp::domain::CompressionMode::automatic, 22}},
    };
    const auto first = cpcp::application::backup_add(
        fixture.repository,
        Fixture::password(),
        {fixture.source},
        options
    ).value().snapshot;
    REQUIRE(first.compression.level == 3);
    REQUIRE(first.compression_rules == options.compression_rules);
    const std::string note_chunk(1024 * 1024, 'n');
    REQUIRE(chunk_encoding(fixture.repository, note_chunk) == 1);
    REQUIRE(chunk_encoding(fixture.repository, archive) == 0);
    REQUIRE(chunk_encoding(fixture.repository, priority) == 0);
    REQUIRE(chunk_encoding(fixture.repository, fallback) == 1);

    const auto first_restore = fixture.root / "restored-rules";
    REQUIRE(cpcp::application::restore_snapshot(
        fixture.repository,
        Fixture::password(),
        1,
        restore_options(first_restore)
    ));
    REQUIRE(read_file(first_restore / "source" / "docs" / "note.txt") == note);
    REQUIRE(read_file(first_restore / "source" / "archive.zip") == archive);
    REQUIRE(read_file(first_restore / "source" / "priority.bin") == priority);
    REQUIRE(read_file(first_restore / "source" / "fallback.dat") == fallback);

    const std::string enabled(32 * 1024, 'e');
    const std::string disabled(32 * 1024, 'x');
    write_file(fixture.source / "enabled.txt", enabled);
    write_file(fixture.source / "disabled.bin", disabled);
    cpcp::application::BackupOptions selective;
    selective.compression.mode = cpcp::domain::CompressionMode::off;
    selective.compression_rules = {
        {"\\.txt$", {cpcp::domain::CompressionMode::automatic, 22}},
    };
    const auto second = cpcp::application::backup_add(
        fixture.repository,
        Fixture::password(),
        {fixture.source},
        selective
    ).value().snapshot;
    REQUIRE(second.compression.mode == cpcp::domain::CompressionMode::off);
    REQUIRE(second.compression_rules == selective.compression_rules);
    REQUIRE(second.stats.new_chunks == 2);
    REQUIRE(chunk_encoding(fixture.repository, enabled) == 1);
    REQUIRE(chunk_encoding(fixture.repository, disabled) == 0);

    const auto second_restore = fixture.root / "restored-selective";
    REQUIRE(cpcp::application::restore_snapshot(
        fixture.repository,
        Fixture::password(),
        2,
        restore_options(second_restore)
    ));
    REQUIRE(read_file(second_restore / "source" / "enabled.txt") == enabled);
    REQUIRE(read_file(second_restore / "source" / "disabled.bin") == disabled);
    verify(fixture.repository);
}

TEST_CASE("interrupted backups retain their path compression rules on resume") {
    Fixture fixture("compression-resume");
    const std::string content(2 * 1024 * 1024, 'r');
    write_file(fixture.source / "note.txt", content);
    cpcp::application::BackupOptions options;
    options.jobs = 2;
    options.compression.mode = cpcp::domain::CompressionMode::off;
    options.compression_rules = {
        {"\\.txt$", {cpcp::domain::CompressionMode::automatic, 3}},
    };
    options.interrupt_after_chunks_for_testing = 1;
    REQUIRE_FALSE(cpcp::application::backup_add(
        fixture.repository,
        Fixture::password(),
        {fixture.source},
        options
    ));
    const auto sessions = cpcp::application::backup_status(
        fixture.repository,
        Fixture::password()
    ).value();
    REQUIRE(sessions.size() == 1);

    const auto resumed = cpcp::application::backup_resume(
        fixture.repository,
        Fixture::password(),
        sessions.front().session_uuid,
        {}
    ).value().snapshot;
    REQUIRE(resumed.compression.mode == cpcp::domain::CompressionMode::off);
    REQUIRE(resumed.compression_rules == options.compression_rules);
    REQUIRE(resumed.stats.chunk_references == 2);
    const std::string first_chunk(1024 * 1024, 'r');
    REQUIRE(chunk_encoding(fixture.repository, first_chunk) == 1);

    const auto destination = fixture.root / "restored";
    REQUIRE(cpcp::application::restore_snapshot(
        fixture.repository,
        Fixture::password(),
        1,
        restore_options(destination)
    ));
    REQUIRE(read_file(destination / "source" / "note.txt") == content);
    verify(fixture.repository);
}

}
