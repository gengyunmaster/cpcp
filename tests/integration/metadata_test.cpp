#include "application/backup_service.hpp"
#include "application/inspection_service.hpp"
#include "application/repository_service.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#endif

namespace {

cpcp::crypto::SecretBytes password() {
    const std::string text = "password";
    cpcp::domain::Bytes bytes;
    for (const char value : text) {
        bytes.push_back(static_cast<std::byte>(static_cast<unsigned char>(value)));
    }
    return cpcp::crypto::SecretBytes::copy(bytes).value();
}

#ifdef _WIN32
void remove_tree(const std::filesystem::path& root) {
    if (!std::filesystem::exists(root)) {
        return;
    }
    for (const auto& entry : std::filesystem::recursive_directory_iterator(root)) {
        SetFileAttributesW(entry.path().c_str(), FILE_ATTRIBUTE_NORMAL);
    }
    std::filesystem::remove_all(root);
}
#endif

#ifndef _WIN32
std::vector<cpcp::repository::ExtendedAttributeInfo> snapshot_xattrs(
    const std::filesystem::path& repository,
    std::uint64_t generation
) {
    const auto unlocked = cpcp::repository::load_config(repository, password()).value();
    const auto summaries = cpcp::repository::list_snapshots(
        repository,
        unlocked.config,
        unlocked.master_key
    ).value();
    const auto summary = std::ranges::find_if(summaries, [&](const auto& candidate) {
        return candidate.context.generation == generation;
    });
    if (summary == summaries.end()) {
        throw std::runtime_error("snapshot is missing in the metadata test");
    }
    auto reader = cpcp::repository::SnapshotReader::open(
        repository,
        unlocked.config,
        unlocked.master_key,
        *summary
    ).value();
    std::vector<cpcp::repository::ExtendedAttributeInfo> result;
    while (true) {
        const auto record = reader.next().value();
        if (!record) {
            break;
        }
        if (record->type == cpcp::crypto::RecordType::extended_attribute) {
            result.push_back(cpcp::repository::parse_extended_attribute(*record).value());
        }
    }
    return result;
}

cpcp::domain::Bytes text_bytes(std::string_view text) {
    const auto bytes = std::as_bytes(std::span(text));
    return cpcp::domain::Bytes(bytes.begin(), bytes.end());
}

const cpcp::repository::ExtendedAttributeInfo* find_xattr(
    const std::vector<cpcp::repository::ExtendedAttributeInfo>& attributes,
    std::string_view name
) {
    const auto found = std::ranges::find_if(attributes, [&](const auto& attribute) {
        return attribute.name == name;
    });
    return found == attributes.end() ? nullptr : &*found;
}

void require_recorded_xattr(
    const std::vector<cpcp::repository::ExtendedAttributeInfo>& attributes,
    std::string_view name,
    const cpcp::domain::Bytes& expected
) {
    const auto* attribute = find_xattr(attributes, name);
    REQUIRE(attribute != nullptr);
    REQUIRE(attribute->value == expected);
    REQUIRE(std::ranges::count_if(attributes, [&](const auto& candidate) {
        return candidate.name == name;
    }) == 1);
}

void require_xattr(
    const std::filesystem::path& path,
    std::string_view name,
    const cpcp::domain::Bytes& expected
) {
    const auto report = cpcp::platform::read_extended_attributes(path).value();
    const auto found = std::ranges::find_if(report.attributes, [&](const auto& attribute) {
        return attribute.name == name;
    });
    REQUIRE(found != report.attributes.end());
    REQUIRE(found->value == expected);
}
#endif

#ifndef _WIN32
TEST_CASE("ownership and privileged permission bits require explicit restoration") {
    const auto root = std::filesystem::path(CPCP_TEST_TEMP_DIR) / "metadata-test";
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
    std::filesystem::permissions(
        source / "a.txt",
        std::filesystem::perms::set_uid | std::filesystem::perms::set_gid,
        std::filesystem::perm_options::add
    );
    REQUIRE(cpcp::application::backup_add(repository, password(), {source}, {}));
    REQUIRE(cpcp::application::backup_add(repository, password(), {source}, {}));

    std::size_t ownership_records = 0;
    std::optional<cpcp::repository::OwnershipInfo> recorded;
    cpcp::application::BrowseOptions browse_options;
    browse_options.snapshot.generation = 3;
    const auto browsed = cpcp::application::browse_snapshot(
        repository,
        password(),
        browse_options,
        false,
        [&](const cpcp::application::SnapshotEntry&) -> cpcp::domain::Result<void> {
            return {};
        }
    );
    REQUIRE(browsed);
    const auto unlocked = cpcp::repository::load_config(repository, password()).value();
    const auto summaries = cpcp::repository::list_snapshots(repository, unlocked.config, unlocked.master_key).value();
    auto reader = cpcp::repository::SnapshotReader::open(repository, unlocked.config, unlocked.master_key, summaries.back()).value();
    while (true) {
        const auto record = reader.next().value();
        if (!record) {
            break;
        }
        if (record->type == cpcp::crypto::RecordType::ownership) {
            recorded = cpcp::repository::parse_ownership(*record).value();
            ++ownership_records;
        }
    }
    REQUIRE(ownership_records == 1);
    const auto source_file = cpcp::platform::BinaryFile::open_read(source / "a.txt").value();
    REQUIRE(recorded->uid == source_file.metadata()->uid);

    cpcp::application::RestoreOptions restore;
    restore.destination = root / "restored-default";
    const auto restored = cpcp::application::restore_snapshot(repository, password(), 3, restore).value();
    REQUIRE(restored.metadata_warnings == 1);
    const auto mode = std::filesystem::status(restore.destination / "source" / "a.txt").permissions();
    REQUIRE((mode & std::filesystem::perms::set_uid) == std::filesystem::perms::none);
    REQUIRE((mode & std::filesystem::perms::set_gid) == std::filesystem::perms::none);

    restore.destination = root / "restored-privileged";
    restore.restore_privileged_bits = true;
    restore.restore_ownership = true;
    REQUIRE(cpcp::application::restore_snapshot(repository, password(), 3, restore));
    const auto privileged = std::filesystem::status(restore.destination / "source" / "a.txt").permissions();
    REQUIRE((privileged & std::filesystem::perms::set_uid) != std::filesystem::perms::none);
    REQUIRE((privileged & std::filesystem::perms::set_gid) != std::filesystem::perms::none);

    cpcp::application::RestoreOptions strict;
    strict.destination = root / "restored-strict";
    strict.strict_metadata = true;
    REQUIRE_FALSE(cpcp::application::restore_snapshot(repository, password(), 3, strict));
    REQUIRE(std::filesystem::is_directory(strict.destination / "tmp"));
    REQUIRE(std::filesystem::is_empty(strict.destination / "tmp"));
    std::filesystem::remove_all(root);
}
#endif

#ifndef _WIN32
TEST_CASE("extended attributes survive backup, incremental reuse, and opt-in restoration") {
    const auto root = std::filesystem::path(CPCP_TEST_TEMP_DIR) / "extended-attribute-test";
    std::filesystem::remove_all(root);
    const auto repository = root / "repo";
    const auto source = root / "source";
    std::filesystem::create_directories(source / "directory");
    {
        std::ofstream(source / "file.txt") << "hello";
    }
    const cpcp::domain::Bytes binary{std::byte{0}, std::byte{0xff}, std::byte{0x10}};
    const cpcp::domain::Bytes text = text_bytes("text");
    const cpcp::domain::Bytes directory = text_bytes("directory");
    const auto set = [&](const std::filesystem::path& path, std::string_view name, const auto& value) {
        const auto result = cpcp::platform::set_extended_attribute(path, name, value);
        if (!result) {
            std::filesystem::remove_all(root);
            SKIP("extended attributes are unavailable on this test filesystem");
        }
    };
    set(source / "file.txt", "user.cpcp-binary", binary);
    set(source / "file.txt", "user.cpcp-text", text);
    set(source / "directory", "user.cpcp-directory", directory);

    cpcp::repository::ConfigOptions config;
    config.kdf = {8192, 1};
    config.chunk_size = 1024 * 1024;
    REQUIRE(cpcp::application::initialize_repository(repository, password(), config));
    auto initial_file = cpcp::platform::BinaryFile::open_read(source / "file.txt").value();
    const auto initial_metadata = initial_file.metadata().value();
    REQUIRE(cpcp::application::backup_add(repository, password(), {source}, {}));
    const auto first_attributes = snapshot_xattrs(repository, 1);
    std::optional<cpcp::repository::OwnershipInfo> initial_ownership;
    std::vector<std::string> initial_warnings;
    const auto initial_unlocked = cpcp::repository::load_config(repository, password()).value();
    const auto initial_summaries = cpcp::repository::list_snapshots(
        repository,
        initial_unlocked.config,
        initial_unlocked.master_key
    ).value();
    auto initial_reader = cpcp::repository::SnapshotReader::open(
        repository,
        initial_unlocked.config,
        initial_unlocked.master_key,
        initial_summaries.front()
    ).value();
    while (true) {
        const auto record = initial_reader.next().value();
        if (!record) {
            break;
        }
        if (record->type == cpcp::crypto::RecordType::ownership) {
            const auto parsed = cpcp::repository::parse_ownership(*record).value();
            if (parsed.path == "file.txt") {
                initial_ownership = parsed;
            }
        } else if (record->type == cpcp::crypto::RecordType::metadata_warning) {
            initial_warnings.push_back(cpcp::repository::parse_metadata_warning(*record).value().reason);
        }
    }
    REQUIRE(first_attributes.size() >= 3);
    require_recorded_xattr(first_attributes, "user.cpcp-binary", binary);
    require_recorded_xattr(first_attributes, "user.cpcp-text", text);
    require_recorded_xattr(first_attributes, "user.cpcp-directory", directory);

    cpcp::application::BackupOptions second_options;
    second_options.trace_metadata_reuse_for_testing = true;
    const auto second = cpcp::application::backup_add(repository, password(), {source}, second_options).value().snapshot;
    const auto second_file = cpcp::platform::BinaryFile::open_read(source / "file.txt").value();
    const auto second_metadata = second_file.metadata().value();
    const auto current_report = cpcp::platform::read_extended_attributes(source / "file.txt").value();
    INFO("Initial file: size=" << initial_metadata.size << ", mtime=" << initial_metadata.mtime_seconds << '.' << initial_metadata.mtime_nanoseconds << ", mode=" << initial_metadata.mode << ", uid=" << initial_metadata.uid << ", gid=" << initial_metadata.gid);
    INFO("Current file: size=" << second_metadata.size << ", mtime=" << second_metadata.mtime_seconds << '.' << second_metadata.mtime_nanoseconds << ", mode=" << second_metadata.mode << ", uid=" << second_metadata.uid << ", gid=" << second_metadata.gid);
    INFO("Initial xattr count=" << first_attributes.size() << "; current count=" << current_report.attributes.size());
    std::string initial_xattr_details;
    for (const auto& attribute : first_attributes) {
        initial_xattr_details += attribute.path + " "
            + cpcp::domain::hex_encode(std::as_bytes(std::span(attribute.name))) + "="
            + cpcp::domain::hex_encode(attribute.value) + ";";
    }
    std::string current_xattr_details;
    for (const auto& attribute : current_report.attributes) {
        current_xattr_details += cpcp::domain::hex_encode(std::as_bytes(std::span(attribute.name)))
            + "=" + cpcp::domain::hex_encode(attribute.value) + ";";
    }
    INFO("Initial xattrs: " << initial_xattr_details);
    INFO("Current xattrs: " << current_xattr_details);
    INFO("Initial ownership: present=" << initial_ownership.has_value()
        << ", uid=" << (initial_ownership ? initial_ownership->uid : 0)
        << ", gid=" << (initial_ownership ? initial_ownership->gid : 0));
    INFO("Initial warnings=" << initial_warnings.size()
        << "; current warnings=" << current_report.warnings.size());
    REQUIRE(second.stats.source_reused_files == 1);
    const auto second_attributes = snapshot_xattrs(repository, 2);
    for (const auto& attribute : second_attributes) {
        INFO(attribute.path << " " << attribute.name);
    }
    REQUIRE(second_attributes.size() >= 3);
    require_recorded_xattr(second_attributes, "user.cpcp-binary", binary);

    const cpcp::domain::Bytes updated_text = text_bytes("updated without changing file content");
    set(source / "file.txt", "user.cpcp-text", updated_text);
    const auto third = cpcp::application::backup_add(repository, password(), {source}, {}).value().snapshot;
    REQUIRE(third.stats.source_reused_files == 0);
    const auto third_attributes = snapshot_xattrs(repository, 3);
    require_recorded_xattr(third_attributes, "user.cpcp-text", updated_text);
    require_recorded_xattr(third_attributes, "user.cpcp-binary", binary);

    std::ofstream(source / "file.txt", std::ios::trunc) << "changed content";
    cpcp::application::BackupOptions interrupted;
    interrupted.interrupt_after_chunks_for_testing = 1;
    REQUIRE_FALSE(cpcp::application::backup_add(
        repository, password(), {source}, interrupted
    ));
    const auto sessions = cpcp::application::backup_status(repository, password()).value();
    REQUIRE(sessions.size() == 1);
    const auto resumed = cpcp::application::backup_resume(
        repository, password(), sessions.front().session_uuid, {}
    ).value().snapshot;
    REQUIRE(resumed.stats.files == 1);
    REQUIRE(snapshot_xattrs(repository, 4).size() >= 3);
    require_recorded_xattr(snapshot_xattrs(repository, 4), "user.cpcp-text", updated_text);
    REQUIRE(cpcp::application::verify_repository(
        repository,
        password(),
        cpcp::application::VerifyOptions{true, false}
    ));

    cpcp::application::RestoreOptions restore;
    restore.destination = root / "restored-default";
    REQUIRE(cpcp::application::restore_snapshot(repository, password(), 4, restore));
    const auto default_report = cpcp::platform::read_extended_attributes(
        restore.destination / "source" / "file.txt"
    ).value();
    REQUIRE(default_report.attributes.empty());

    restore.destination = root / "restored-attributes";
    restore.restore_extended_attributes = true;
    REQUIRE(cpcp::application::restore_snapshot(repository, password(), 4, restore));
    require_xattr(restore.destination / "source" / "file.txt", "user.cpcp-binary", binary);
    require_xattr(restore.destination / "source" / "file.txt", "user.cpcp-text", updated_text);
    require_xattr(restore.destination / "source" / "directory", "user.cpcp-directory", directory);
    std::filesystem::remove_all(root);
}
#endif

#ifdef _WIN32
TEST_CASE("Windows native attributes and creation time survive restoration") {
    const auto root = std::filesystem::path(CPCP_TEST_TEMP_DIR) / "native-metadata-test";
    remove_tree(root);
    const auto repository = root / "repo";
    const auto source = root / "source";
    std::filesystem::create_directories(source / "directory");
    {
        std::ofstream(source / "file.txt") << "hello";
    }
    constexpr DWORD mask = FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN
        | FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;
    REQUIRE(SetFileAttributesW((source / "file.txt").c_str(), mask));
    REQUIRE(SetFileAttributesW((source / "directory").c_str(), FILE_ATTRIBUTE_HIDDEN));
    auto source_file = cpcp::platform::BinaryFile::open_read(source / "file.txt").value();
    const auto source_metadata = source_file.metadata().value();

    cpcp::repository::ConfigOptions config;
    config.kdf = {8192, 1};
    config.chunk_size = 1024 * 1024;
    REQUIRE(cpcp::application::initialize_repository(repository, password(), config));
    REQUIRE(cpcp::application::backup_add(repository, password(), {source}, {}));

    const auto unlocked = cpcp::repository::load_config(repository, password()).value();
    const auto summaries = cpcp::repository::list_snapshots(repository, unlocked.config, unlocked.master_key).value();
    auto reader = cpcp::repository::SnapshotReader::open(repository, unlocked.config, unlocked.master_key, summaries.back()).value();
    std::optional<cpcp::domain::NativeMetadata> recorded;
    while (true) {
        const auto record = reader.next().value();
        if (!record) {
            break;
        }
        if (record->type == cpcp::crypto::RecordType::file_header) {
            const auto file = cpcp::repository::parse_file_header(*record).value();
            if (file.path == "file.txt") {
                recorded = file.native;
            }
        }
    }
    REQUIRE(recorded == source_metadata.native);

    cpcp::application::RestoreOptions restore;
    restore.destination = root / "restored";
    REQUIRE(cpcp::application::restore_snapshot(repository, password(), 1, restore));
    auto restored_file = cpcp::platform::BinaryFile::open_read(restore.destination / "source" / "file.txt").value();
    const auto restored_metadata = restored_file.metadata().value();
    REQUIRE(restored_metadata.native == source_metadata.native);
    REQUIRE((GetFileAttributesW((restore.destination / "source" / "directory").c_str()) & FILE_ATTRIBUTE_HIDDEN) != 0);
    REQUIRE(cpcp::application::verify_repository(repository, password(), {true, false}));
    remove_tree(root);
}
#endif

}
