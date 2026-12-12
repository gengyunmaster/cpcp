#pragma once

#include "domain/result.hpp"
#include "domain/metadata.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string_view>

namespace cpcp::platform {

struct FileMetadata {
    std::uint64_t size = 0;
    std::int64_t mtime_seconds = 0;
    std::uint32_t mtime_nanoseconds = 0;
    std::uint64_t device = 0;
    std::uint64_t inode = 0;
    std::uint32_t mode = 0;
    std::uint64_t uid = 0;
    std::uint64_t gid = 0;
    bool has_ownership = false;
    std::optional<domain::NativeMetadata> native;
};

class BinaryFile {
public:
    static domain::Result<BinaryFile> create_new(const std::filesystem::path& path);
    static domain::Result<BinaryFile> open_read(const std::filesystem::path& path);
    static domain::Result<BinaryFile> open_read_write(const std::filesystem::path& path);

    BinaryFile(const BinaryFile&) = delete;
    BinaryFile& operator=(const BinaryFile&) = delete;
    BinaryFile(BinaryFile&& other) noexcept;
    BinaryFile& operator=(BinaryFile&& other) noexcept;
    ~BinaryFile();

    domain::Result<void> write_all(std::span<const std::byte> bytes);
    domain::Result<std::size_t> read_some(std::span<std::byte> output);
    domain::Result<void> read_exact(std::span<std::byte> output);
    domain::Result<void> seek(std::uint64_t offset);
    domain::Result<void> truncate(std::uint64_t size);
    domain::Result<void> flush();
    domain::Result<void> close();
    domain::Result<FileMetadata> metadata() const;
    bool is_open() const;

private:
    explicit BinaryFile(std::intptr_t handle);

    std::intptr_t handle_ = -1;
};

domain::Result<void> set_modification_time(
    const std::filesystem::path& path,
    std::int64_t seconds,
    std::uint32_t nanoseconds
);
domain::Result<void> set_ownership(
    const std::filesystem::path& path,
    std::uint64_t uid,
    std::uint64_t gid
);
domain::Result<void> sync_directory(const std::filesystem::path& path);
domain::Result<void> create_directories_no_follow(const std::filesystem::path& path);
domain::Result<bool> requires_content_recall(const std::filesystem::path& path);
domain::Result<std::optional<domain::NativeMetadata>> read_native_metadata(
    const std::filesystem::path& path
);
domain::Result<void> apply_native_metadata(
    const std::filesystem::path& path,
    const domain::NativeMetadata& metadata
);
domain::Result<domain::ExtendedAttributeReport> read_extended_attributes(
    const std::filesystem::path& path
);
domain::Result<void> set_extended_attribute(
    const std::filesystem::path& path,
    std::string_view name,
    std::span<const std::byte> value
);
domain::Result<std::uint64_t> volume_identity(const std::filesystem::path& path);
domain::Result<void> publish_no_replace(
    const std::filesystem::path& temporary,
    const std::filesystem::path& final
);
domain::Result<void> replace_file(
    const std::filesystem::path& temporary,
    const std::filesystem::path& final
);

}
