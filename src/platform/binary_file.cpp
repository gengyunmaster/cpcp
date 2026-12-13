#include "platform/binary_file.hpp"

#include <algorithm>
#include <cerrno>
#include <cwchar>
#include <limits>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/fs.h>
#include <sys/syscall.h>
#elif defined(__APPLE__)
#include <stdio.h>
#endif
#endif

namespace cpcp::platform {

using domain::Error;
using domain::ErrorCode;

namespace {

#ifndef _WIN32
std::string native_error(int error) {
    return std::generic_category().message(error);
}
#endif

domain::Result<void> close_native(std::intptr_t handle) {
#ifdef _WIN32
    if (!CloseHandle(reinterpret_cast<HANDLE>(handle))) {
        return std::unexpected(Error{ErrorCode::permanent_io, "CloseHandle failed"});
    }
#else
    if (close(static_cast<int>(handle)) != 0) {
        return std::unexpected(Error{ErrorCode::permanent_io, native_error(errno)});
    }
#endif
    return {};
}

#ifdef _WIN32
std::string windows_failure(std::string_view operation, const std::filesystem::path& path) {
    const auto error = GetLastError();
    return std::string(operation) + " failed for " + path.string()
        + " with Windows error " + std::to_string(error);
}

constexpr DWORD preserved_windows_attributes =
    FILE_ATTRIBUTE_READONLY
    | FILE_ATTRIBUTE_HIDDEN
    | FILE_ATTRIBUTE_SYSTEM
    | FILE_ATTRIBUTE_ARCHIVE
    | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;

std::pair<std::int64_t, std::uint32_t> unix_time_from_filetime(const FILETIME& time) {
    ULARGE_INTEGER ticks;
    ticks.LowPart = time.dwLowDateTime;
    ticks.HighPart = time.dwHighDateTime;
    constexpr std::uint64_t epoch_seconds = 11644473600ULL;
    constexpr std::uint64_t ticks_per_second = 10000000ULL;
    const auto seconds = ticks.QuadPart / ticks_per_second;
    return {
        static_cast<std::int64_t>(seconds) - static_cast<std::int64_t>(epoch_seconds),
        static_cast<std::uint32_t>((ticks.QuadPart % ticks_per_second) * 100),
    };
}

domain::Result<FILETIME> filetime_from_unix(
    std::int64_t seconds,
    std::uint32_t nanoseconds
) {
    constexpr std::int64_t epoch_seconds = 11644473600LL;
    constexpr std::uint64_t ticks_per_second = 10000000ULL;
    if (nanoseconds > 999999999 || seconds < -epoch_seconds
        || seconds > std::numeric_limits<std::int64_t>::max() - epoch_seconds) {
        return std::unexpected(Error{ErrorCode::unsupported, "timestamp is outside the NTFS range"});
    }
    const auto windows_seconds = static_cast<std::uint64_t>(seconds + epoch_seconds);
    const auto fractional_ticks = static_cast<std::uint64_t>(nanoseconds / 100);
    if (windows_seconds > (std::numeric_limits<std::uint64_t>::max() - fractional_ticks) / ticks_per_second) {
        return std::unexpected(Error{ErrorCode::unsupported, "timestamp is outside the NTFS range"});
    }
    const auto ticks = windows_seconds * ticks_per_second + fractional_ticks;
    FILETIME result{};
    result.dwLowDateTime = static_cast<DWORD>(ticks & 0xffffffffULL);
    result.dwHighDateTime = static_cast<DWORD>(ticks >> 32U);
    return result;
}

domain::Result<void> validate_regular_handle(HANDLE handle) {
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(handle, &info)) {
        return std::unexpected(Error{ErrorCode::permanent_io, "GetFileInformationByHandle failed"});
    }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return std::unexpected(Error{
            ErrorCode::permanent_io,
            "file is not a regular non-reparse-point file",
        });
    }
    return {};
}
#endif

}

BinaryFile::BinaryFile(std::intptr_t handle) : handle_(handle) {
}

domain::Result<BinaryFile> BinaryFile::create_new(const std::filesystem::path& path) {
#ifdef _WIN32
    HANDLE handle = CreateFileW(
        path.c_str(),
        GENERIC_WRITE,
        FILE_SHARE_READ,
        nullptr,
        CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    );
    if (handle == INVALID_HANDLE_VALUE) {
        return std::unexpected(Error{ErrorCode::permanent_io, windows_failure("CreateFileW", path)});
    }
    return BinaryFile(reinterpret_cast<std::intptr_t>(handle));
#else
    int flags = O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    const int handle = open(path.c_str(), flags, S_IRUSR | S_IWUSR);
    if (handle < 0) {
        return std::unexpected(Error{ErrorCode::permanent_io, native_error(errno)});
    }
    return BinaryFile(handle);
#endif
}

domain::Result<BinaryFile> BinaryFile::open_read(const std::filesystem::path& path) {
#ifdef _WIN32
    HANDLE handle = CreateFileW(
        path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    );
    if (handle == INVALID_HANDLE_VALUE) {
        return std::unexpected(Error{ErrorCode::permanent_io, windows_failure("CreateFileW", path)});
    }
    const auto regular = validate_regular_handle(handle);
    if (!regular) {
        CloseHandle(handle);
        return std::unexpected(regular.error());
    }
    return BinaryFile(reinterpret_cast<std::intptr_t>(handle));
#else
    int flags = O_RDONLY | O_CLOEXEC;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    const int handle = open(path.c_str(), flags);
    if (handle < 0) {
        return std::unexpected(Error{ErrorCode::permanent_io, native_error(errno)});
    }
    struct stat status {};
    if (fstat(handle, &status) != 0 || !S_ISREG(status.st_mode)) {
        ::close(handle);
        return std::unexpected(Error{ErrorCode::permanent_io, "file is not a regular file"});
    }
    return BinaryFile(handle);
#endif
}

domain::Result<BinaryFile> BinaryFile::open_read_write(const std::filesystem::path& path) {
#ifdef _WIN32
    HANDLE handle = CreateFileW(
        path.c_str(),
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    );
    if (handle == INVALID_HANDLE_VALUE) {
        return std::unexpected(Error{ErrorCode::permanent_io, windows_failure("CreateFileW", path)});
    }
    const auto regular = validate_regular_handle(handle);
    if (!regular) {
        CloseHandle(handle);
        return std::unexpected(regular.error());
    }
    return BinaryFile(reinterpret_cast<std::intptr_t>(handle));
#else
    int flags = O_RDWR | O_CLOEXEC;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    const int handle = open(path.c_str(), flags);
    if (handle < 0) {
        return std::unexpected(Error{ErrorCode::permanent_io, native_error(errno)});
    }
    struct stat status {};
    if (fstat(handle, &status) != 0 || !S_ISREG(status.st_mode)) {
        ::close(handle);
        return std::unexpected(Error{ErrorCode::permanent_io, "file is not a regular file"});
    }
    return BinaryFile(handle);
#endif
}

BinaryFile::BinaryFile(BinaryFile&& other) noexcept
    : handle_(std::exchange(other.handle_, -1)) {
}

BinaryFile& BinaryFile::operator=(BinaryFile&& other) noexcept {
    if (this != &other) {
        if (is_open()) {
            std::ignore = close();
        }
        handle_ = std::exchange(other.handle_, -1);
    }
    return *this;
}

BinaryFile::~BinaryFile() {
    if (is_open()) {
        std::ignore = close();
    }
}

bool BinaryFile::is_open() const {
    return handle_ != -1;
}

domain::Result<void> BinaryFile::write_all(std::span<const std::byte> bytes) {
    std::size_t offset = 0;
    while (offset < bytes.size()) {
#ifdef _WIN32
        const auto remaining = bytes.size() - offset;
        const DWORD requested = static_cast<DWORD>(std::min<std::size_t>(
            remaining,
            std::numeric_limits<DWORD>::max()
        ));
        DWORD written = 0;
        if (!WriteFile(
                reinterpret_cast<HANDLE>(handle_),
                bytes.data() + offset,
                requested,
                &written,
                nullptr
            )) {
            return std::unexpected(Error{ErrorCode::permanent_io, "WriteFile failed"});
        }
#else
        const ssize_t written = write(
            static_cast<int>(handle_),
            bytes.data() + offset,
            bytes.size() - offset
        );
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written < 0) {
            return std::unexpected(Error{ErrorCode::permanent_io, native_error(errno)});
        }
#endif
        if (written == 0) {
            return std::unexpected(Error{ErrorCode::permanent_io, "zero-length file write"});
        }
        offset += static_cast<std::size_t>(written);
    }
    return {};
}

domain::Result<std::size_t> BinaryFile::read_some(std::span<std::byte> output) {
    if (output.empty()) {
        return std::size_t{0};
    }
#ifdef _WIN32
    const DWORD requested = static_cast<DWORD>(std::min<std::size_t>(
        output.size(),
        std::numeric_limits<DWORD>::max()
    ));
    DWORD count = 0;
    if (!ReadFile(
            reinterpret_cast<HANDLE>(handle_),
            output.data(),
            requested,
            &count,
            nullptr
        )) {
        return std::unexpected(Error{ErrorCode::permanent_io, "ReadFile failed"});
    }
#else
    ssize_t count = 0;
    do {
        count = read(static_cast<int>(handle_), output.data(), output.size());
    } while (count < 0 && errno == EINTR);
    if (count < 0) {
        return std::unexpected(Error{ErrorCode::permanent_io, native_error(errno)});
    }
#endif
    return static_cast<std::size_t>(count);
}

domain::Result<void> BinaryFile::read_exact(std::span<std::byte> output) {
    std::size_t offset = 0;
    while (offset < output.size()) {
        const auto count = read_some(output.subspan(offset));
        if (!count) {
            return std::unexpected(count.error());
        }
        if (*count == 0) {
            return std::unexpected(Error{ErrorCode::integrity, "unexpected end of file"});
        }
        offset += *count;
    }
    return {};
}

domain::Result<void> BinaryFile::seek(std::uint64_t offset) {
    if (offset > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        return std::unexpected(Error{ErrorCode::permanent_io, "file offset is out of range"});
    }
#ifdef _WIN32
    LARGE_INTEGER position{};
    position.QuadPart = static_cast<LONGLONG>(offset);
    if (!SetFilePointerEx(reinterpret_cast<HANDLE>(handle_), position, nullptr, FILE_BEGIN)) {
        return std::unexpected(Error{ErrorCode::permanent_io, "SetFilePointerEx failed"});
    }
#else
    if (offset > static_cast<std::uint64_t>(std::numeric_limits<off_t>::max())) {
        return std::unexpected(Error{ErrorCode::permanent_io, "file offset is out of range"});
    }
    off_t positioned = 0;
    do {
        positioned = lseek(static_cast<int>(handle_), static_cast<off_t>(offset), SEEK_SET);
    } while (positioned < 0 && errno == EINTR);
    if (positioned < 0) {
        return std::unexpected(Error{ErrorCode::permanent_io, native_error(errno)});
    }
#endif
    return {};
}

domain::Result<void> BinaryFile::truncate(std::uint64_t size) {
    const auto positioned = seek(size);
    if (!positioned) {
        return positioned;
    }
#ifdef _WIN32
    if (!SetEndOfFile(reinterpret_cast<HANDLE>(handle_))) {
        return std::unexpected(Error{ErrorCode::permanent_io, "SetEndOfFile failed"});
    }
#else
    if (size > static_cast<std::uint64_t>(std::numeric_limits<off_t>::max())) {
        return std::unexpected(Error{ErrorCode::permanent_io, "file size is out of range"});
    }
    if (ftruncate(static_cast<int>(handle_), static_cast<off_t>(size)) != 0) {
        return std::unexpected(Error{ErrorCode::permanent_io, native_error(errno)});
    }
#endif
    return {};
}

domain::Result<void> BinaryFile::flush() {
#ifdef _WIN32
    if (!FlushFileBuffers(reinterpret_cast<HANDLE>(handle_))) {
        return std::unexpected(Error{ErrorCode::permanent_io, "FlushFileBuffers failed"});
    }
#elif defined(__APPLE__)
    if (fcntl(static_cast<int>(handle_), F_FULLFSYNC) != 0) {
        return std::unexpected(Error{ErrorCode::permanent_io, native_error(errno)});
    }
#else
    if (fsync(static_cast<int>(handle_)) != 0) {
        return std::unexpected(Error{ErrorCode::permanent_io, native_error(errno)});
    }
#endif
    return {};
}

domain::Result<void> BinaryFile::close() {
    if (!is_open()) {
        return {};
    }
    const auto handle = std::exchange(handle_, -1);
    return close_native(handle);
}

domain::Result<FileMetadata> BinaryFile::metadata() const {
    FileMetadata metadata;
#ifdef _WIN32
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(reinterpret_cast<HANDLE>(handle_), &size)) {
        return std::unexpected(Error{ErrorCode::permanent_io, "GetFileSizeEx failed"});
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(reinterpret_cast<HANDLE>(handle_), &info)) {
        return std::unexpected(Error{ErrorCode::permanent_io, "GetFileInformationByHandle failed"});
    }
    metadata.size = static_cast<std::uint64_t>(size.QuadPart);
    const auto modified = unix_time_from_filetime(info.ftLastWriteTime);
    metadata.mtime_seconds = modified.first;
    metadata.mtime_nanoseconds = modified.second;
    metadata.device = info.dwVolumeSerialNumber;
    metadata.inode = static_cast<std::uint64_t>(info.nFileIndexHigh) << 32
        | info.nFileIndexLow;
    metadata.mode = (info.dwFileAttributes & FILE_ATTRIBUTE_READONLY) ? 0444 : 0666;
    domain::NativeMetadata native;
    native.has_creation_time = true;
    const auto created = unix_time_from_filetime(info.ftCreationTime);
    native.creation_seconds = created.first;
    native.creation_nanoseconds = created.second;
    native.attributes = info.dwFileAttributes & preserved_windows_attributes;
    metadata.native = native;
    return metadata;
#else
    struct stat status {};
    if (fstat(static_cast<int>(handle_), &status) != 0) {
        return std::unexpected(Error{ErrorCode::permanent_io, native_error(errno)});
    }
    metadata.size = static_cast<std::uint64_t>(status.st_size);
#ifdef __APPLE__
    metadata.mtime_seconds = status.st_mtimespec.tv_sec;
    metadata.mtime_nanoseconds = static_cast<std::uint32_t>(status.st_mtimespec.tv_nsec);
#else
    metadata.mtime_seconds = status.st_mtim.tv_sec;
    metadata.mtime_nanoseconds = static_cast<std::uint32_t>(status.st_mtim.tv_nsec);
#endif
    metadata.device = static_cast<std::uint64_t>(status.st_dev);
    metadata.inode = status.st_ino;
    metadata.mode = static_cast<std::uint32_t>(status.st_mode & 07777);
    metadata.uid = static_cast<std::uint64_t>(status.st_uid);
    metadata.gid = static_cast<std::uint64_t>(status.st_gid);
    metadata.has_ownership = true;
    return metadata;
#endif
}

domain::Result<void> set_modification_time(
    const std::filesystem::path& path,
    std::int64_t seconds,
    std::uint32_t nanoseconds
) {
    if (nanoseconds > 999999999) {
        return std::unexpected(Error{ErrorCode::usage, "invalid modification timestamp"});
    }
#ifdef _WIN32
    constexpr std::int64_t epoch_seconds = 11644473600LL;
    constexpr std::uint64_t ticks_per_second = 10000000ULL;
    if (seconds < -epoch_seconds || seconds > std::numeric_limits<std::int64_t>::max() - epoch_seconds) {
        return std::unexpected(Error{ErrorCode::unsupported, "timestamp is outside the NTFS range"});
    }
    const auto windows_seconds = static_cast<std::uint64_t>(seconds + epoch_seconds);
    const auto fractional_ticks = static_cast<std::uint64_t>(nanoseconds / 100);
    if (windows_seconds > (std::numeric_limits<std::uint64_t>::max() - fractional_ticks) / ticks_per_second) {
        return std::unexpected(Error{ErrorCode::unsupported, "timestamp is outside the NTFS range"});
    }
    const auto ticks = windows_seconds * ticks_per_second + fractional_ticks;
    HANDLE handle = CreateFileW(
        path.c_str(),
        FILE_WRITE_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr
    );
    if (handle == INVALID_HANDLE_VALUE) {
        return std::unexpected(Error{ErrorCode::permanent_io, windows_failure("CreateFileW while setting the timestamp", path)});
    }
    FILETIME write_time{};
    write_time.dwLowDateTime = static_cast<DWORD>(ticks & 0xffffffffULL);
    write_time.dwHighDateTime = static_cast<DWORD>(ticks >> 32U);
    const auto succeeded = SetFileTime(handle, nullptr, nullptr, &write_time);
    const auto error = GetLastError();
    CloseHandle(handle);
    if (!succeeded) {
        return std::unexpected(Error{ErrorCode::permanent_io, "SetFileTime failed with error " + std::to_string(error)});
    }
#else
    timespec times[2]{};
    times[0].tv_nsec = UTIME_OMIT;
    times[1].tv_sec = static_cast<time_t>(seconds);
    times[1].tv_nsec = static_cast<long>(nanoseconds);
    if (utimensat(AT_FDCWD, path.c_str(), times, AT_SYMLINK_NOFOLLOW) != 0) {
        return std::unexpected(Error{ErrorCode::permanent_io, native_error(errno)});
    }
#endif
    return {};
}

domain::Result<void> set_ownership(
    const std::filesystem::path& path,
    std::uint64_t uid,
    std::uint64_t gid
) {
#ifdef _WIN32
    static_cast<void>(path);
    static_cast<void>(uid);
    static_cast<void>(gid);
    return std::unexpected(Error{ErrorCode::unsupported, "POSIX ownership restoration is unavailable on Windows"});
#else
    if (uid > std::numeric_limits<uid_t>::max() || gid > std::numeric_limits<gid_t>::max()) {
        return std::unexpected(Error{ErrorCode::usage, "ownership value is out of range"});
    }
    if (lchown(path.c_str(), static_cast<uid_t>(uid), static_cast<gid_t>(gid)) != 0) {
        return std::unexpected(Error{ErrorCode::permanent_io, native_error(errno)});
    }
    return {};
#endif
}

domain::Result<std::optional<domain::NativeMetadata>> read_native_metadata(
    const std::filesystem::path& path
) {
#ifdef _WIN32
    WIN32_FILE_ATTRIBUTE_DATA data{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data)) {
        return std::unexpected(Error{
            ErrorCode::permanent_io,
            windows_failure("GetFileAttributesExW", path),
        });
    }
    domain::NativeMetadata result;
    result.has_creation_time = true;
    const auto created = unix_time_from_filetime(data.ftCreationTime);
    result.creation_seconds = created.first;
    result.creation_nanoseconds = created.second;
    result.attributes = data.dwFileAttributes & preserved_windows_attributes;
    return std::optional<domain::NativeMetadata>{result};
#else
    static_cast<void>(path);
    return std::optional<domain::NativeMetadata>{};
#endif
}

domain::Result<void> apply_native_metadata(
    const std::filesystem::path& path,
    const domain::NativeMetadata& metadata
) {
#ifdef _WIN32
    if (metadata.has_creation_time) {
        const auto created = filetime_from_unix(
            metadata.creation_seconds,
            metadata.creation_nanoseconds
        );
        if (!created) {
            return std::unexpected(created.error());
        }
        HANDLE handle = CreateFileW(
            path.c_str(),
            FILE_WRITE_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr
        );
        if (handle == INVALID_HANDLE_VALUE) {
            return std::unexpected(Error{
                ErrorCode::permanent_io,
                windows_failure("CreateFileW while setting creation time", path),
            });
        }
        const auto succeeded = SetFileTime(handle, &*created, nullptr, nullptr);
        const auto error = succeeded ? ERROR_SUCCESS : GetLastError();
        CloseHandle(handle);
        if (!succeeded) {
            return std::unexpected(Error{
                ErrorCode::permanent_io,
                "SetFileTime failed with error " + std::to_string(error),
            });
        }
    }
    const auto current = GetFileAttributesW(path.c_str());
    if (current == INVALID_FILE_ATTRIBUTES) {
        return std::unexpected(Error{
            ErrorCode::permanent_io,
            windows_failure("GetFileAttributesW", path),
        });
    }
    const auto desired = (current & ~preserved_windows_attributes) | metadata.attributes;
    if (desired != current && !SetFileAttributesW(path.c_str(), desired)) {
        return std::unexpected(Error{
            ErrorCode::permanent_io,
            windows_failure("SetFileAttributesW", path),
        });
    }
    return {};
#else
    static_cast<void>(path);
    static_cast<void>(metadata);
    return std::unexpected(Error{ErrorCode::unsupported, "native Windows metadata is unavailable on this platform"});
#endif
}

domain::Result<domain::ExtendedAttributeReport> read_extended_attributes(
    const std::filesystem::path& path
) {
    domain::ExtendedAttributeReport report;
#ifdef _WIN32
    static_cast<void>(path);
    return report;
#else
    constexpr std::size_t list_limit = 1024 * 1024;
    constexpr std::size_t value_limit = 256 * 1024;
    constexpr std::size_t attribute_limit = 64;
    constexpr std::size_t name_limit = 255;
#ifdef __APPLE__
    const auto count = listxattr(path.c_str(), nullptr, 0, 0);
#else
    const auto count = listxattr(path.c_str(), nullptr, 0);
#endif
    if (count < 0) {
        report.warnings.push_back("could not list extended attributes: " + native_error(errno));
        return report;
    }
    if (count == 0) {
        return report;
    }
    if (static_cast<std::uint64_t>(count) > list_limit) {
        report.warnings.push_back("extended attribute name list exceeds its limit");
        return report;
    }
    std::string names(static_cast<std::size_t>(count), '\0');
#ifdef __APPLE__
    const auto listed = listxattr(path.c_str(), names.data(), names.size(), 0);
#else
    const auto listed = listxattr(path.c_str(), names.data(), names.size());
#endif
    if (listed < 0) {
        report.warnings.push_back("could not list extended attributes: " + native_error(errno));
        return report;
    }
    if (listed > count) {
        report.warnings.push_back("extended attribute name list changed during capture");
        return report;
    }
    names.resize(static_cast<std::size_t>(listed));
    std::size_t offset = 0;
    while (offset < names.size()) {
        const auto end = names.find('\0', offset);
        const auto length = (end == std::string::npos ? names.size() : end) - offset;
        const std::string name = names.substr(offset, length);
        offset += length + 1;
        if (name.empty()) {
            continue;
        }
        if (report.attributes.size() == attribute_limit) {
            report.warnings.push_back("extended attribute count exceeds its limit");
            break;
        }
        if (name.size() > name_limit) {
            report.warnings.push_back("an extended attribute name exceeds its limit");
            continue;
        }
#ifdef __APPLE__
        const auto size = getxattr(path.c_str(), name.c_str(), nullptr, 0, 0, 0);
#else
        const auto size = getxattr(path.c_str(), name.c_str(), nullptr, 0);
#endif
        if (size < 0) {
            report.warnings.push_back("could not read an extended attribute: " + native_error(errno));
            continue;
        }
        if (static_cast<std::uint64_t>(size) > value_limit) {
            report.warnings.push_back("an extended attribute value exceeds its limit");
            continue;
        }
        domain::Bytes value(static_cast<std::size_t>(size));
#ifdef __APPLE__
        const auto read = getxattr(path.c_str(), name.c_str(), value.data(), value.size(), 0, 0);
#else
        const auto read = getxattr(path.c_str(), name.c_str(), value.data(), value.size());
#endif
        if (read < 0) {
            report.warnings.push_back("could not read an extended attribute: " + native_error(errno));
            continue;
        }
        if (read != size) {
            report.warnings.push_back("an extended attribute value changed during capture");
            continue;
        }
        value.resize(static_cast<std::size_t>(read));
        report.attributes.push_back({std::move(name), std::move(value)});
    }
    std::ranges::sort(report.attributes, [](const auto& left, const auto& right) {
        return left.name < right.name;
    });
    std::ranges::sort(report.warnings);
    return report;
#endif
}

domain::Result<void> set_extended_attribute(
    const std::filesystem::path& path,
    std::string_view name,
    std::span<const std::byte> value
) {
    if (name.empty() || name.size() > 255 || name.find('\0') != std::string_view::npos) {
        return std::unexpected(Error{ErrorCode::usage, "invalid extended attribute name"});
    }
#ifdef _WIN32
    static_cast<void>(path);
    static_cast<void>(name);
    static_cast<void>(value);
    return std::unexpected(Error{ErrorCode::unsupported, "extended attributes are unavailable on Windows"});
#else
    const std::string terminated(name);
#ifdef __APPLE__
    const auto result = setxattr(
        path.c_str(),
        terminated.c_str(),
        value.data(),
        value.size(),
        0,
        0
    );
#else
    const auto result = setxattr(path.c_str(), terminated.c_str(), value.data(), value.size(), 0);
#endif
    if (result != 0) {
        return std::unexpected(Error{ErrorCode::permanent_io, native_error(errno)});
    }
    return {};
#endif
}

domain::Result<void> create_directories_no_follow(const std::filesystem::path& path) {
    if (path.empty()) {
        return std::unexpected(Error{ErrorCode::usage, "directory path is empty"});
    }
    std::error_code error;
    const auto absolute = std::filesystem::absolute(path, error).lexically_normal();
    if (error) {
        return std::unexpected(Error{ErrorCode::permanent_io, error.message()});
    }
    auto current = absolute.root_path();
    for (const auto& component : absolute.relative_path()) {
        if (component.empty() || component == ".") {
            continue;
        }
        if (component == "..") {
            return std::unexpected(Error{ErrorCode::conflict, "directory path escapes its normalized root"});
        }
        current /= component;
        auto status = std::filesystem::symlink_status(current, error);
        if (error == std::errc::no_such_file_or_directory) {
            error.clear();
            std::filesystem::create_directory(current, error);
            if (error) {
                return std::unexpected(Error{ErrorCode::permanent_io, error.message()});
            }
            status = std::filesystem::symlink_status(current, error);
        }
        if (error) {
            return std::unexpected(Error{ErrorCode::permanent_io, error.message()});
        }
        if (!std::filesystem::is_directory(status) || std::filesystem::is_symlink(status)) {
            return std::unexpected(Error{ErrorCode::conflict, "directory path contains a non-directory or symbolic link"});
        }
#ifdef _WIN32
        const auto attributes = GetFileAttributesW(current.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES) {
            return std::unexpected(Error{ErrorCode::permanent_io, "GetFileAttributesW failed during directory creation"});
        }
        if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            return std::unexpected(Error{ErrorCode::conflict, "directory path contains a reparse point"});
        }
#endif
    }
    return {};
}

domain::Result<std::uint64_t> volume_identity(const std::filesystem::path& path) {
#ifdef _WIN32
    std::error_code error;
    const auto absolute = std::filesystem::absolute(path, error);
    if (error) {
        return std::unexpected(Error{ErrorCode::permanent_io, error.message()});
    }
    std::wstring volume(32768, L'\0');
    if (!GetVolumePathNameW(absolute.c_str(), volume.data(), static_cast<DWORD>(volume.size()))) {
        return std::unexpected(Error{ErrorCode::permanent_io, windows_failure("GetVolumePathNameW", path)});
    }
    volume.resize(std::wcslen(volume.c_str()));
    DWORD serial = 0;
    if (!GetVolumeInformationW(
            volume.c_str(),
            nullptr,
            0,
            &serial,
            nullptr,
            nullptr,
            nullptr,
            0
        )) {
        return std::unexpected(Error{ErrorCode::permanent_io, windows_failure("GetVolumeInformationW", path)});
    }
    return static_cast<std::uint64_t>(serial);
#else
    struct stat status {};
    if (stat(path.c_str(), &status) != 0) {
        return std::unexpected(Error{ErrorCode::permanent_io, native_error(errno)});
    }
    return static_cast<std::uint64_t>(status.st_dev);
#endif
}

domain::Result<bool> requires_content_recall(const std::filesystem::path& path) {
#ifdef _WIN32
    const auto attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        return std::unexpected(Error{ErrorCode::permanent_io, "GetFileAttributesW failed while checking offline status"});
    }
    constexpr DWORD recall_flags = FILE_ATTRIBUTE_OFFLINE
        | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
        | FILE_ATTRIBUTE_RECALL_ON_OPEN;
    return (attributes & recall_flags) != 0;
#else
    static_cast<void>(path);
    return false;
#endif
}

domain::Result<void> sync_directory(const std::filesystem::path& path) {
#ifdef _WIN32
    const HANDLE directory = CreateFileW(
        path.c_str(),
        GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr
    );
    if (directory == INVALID_HANDLE_VALUE) {
        return std::unexpected(Error{
            ErrorCode::permanent_io,
            windows_failure("CreateFileW for directory synchronization", path),
        });
    }
    const auto succeeded = FlushFileBuffers(directory);
    const auto error = succeeded ? ERROR_SUCCESS : GetLastError();
    const auto closed = CloseHandle(directory);
    if (!succeeded) {
        return std::unexpected(Error{
            ErrorCode::permanent_io,
            "FlushFileBuffers failed for directory " + path.string()
                + " with Windows error " + std::to_string(error),
        });
    }
    if (!closed) {
        return std::unexpected(Error{ErrorCode::permanent_io, "CloseHandle failed for a directory"});
    }
    return {};
#else
    int flags = O_RDONLY | O_CLOEXEC;
#ifdef O_DIRECTORY
    flags |= O_DIRECTORY;
#endif
    const int directory = open(path.c_str(), flags);
    if (directory < 0) {
        return std::unexpected(Error{ErrorCode::permanent_io, native_error(errno)});
    }
#ifdef __APPLE__
    const int result = fcntl(directory, F_FULLFSYNC);
#else
    const int result = fsync(directory);
#endif
    const int error = errno;
    close(directory);
    if (result != 0) {
        return std::unexpected(Error{ErrorCode::permanent_io, native_error(error)});
    }
    return {};
#endif
}

domain::Result<void> publish_no_replace(
    const std::filesystem::path& temporary,
    const std::filesystem::path& final
) {
#ifdef _WIN32
    if (!MoveFileExW(temporary.c_str(), final.c_str(), MOVEFILE_WRITE_THROUGH)) {
        return std::unexpected(Error{
            ErrorCode::permanent_io,
            windows_failure("MoveFileExW", temporary) + "; destination " + final.string(),
        });
    }
    return {};
#elif defined(__linux__) && defined(SYS_renameat2)
    if (syscall(
            SYS_renameat2,
            AT_FDCWD,
            temporary.c_str(),
            AT_FDCWD,
            final.c_str(),
            RENAME_NOREPLACE
        ) != 0) {
        return std::unexpected(Error{ErrorCode::permanent_io, native_error(errno)});
    }
    return {};
#elif defined(__APPLE__)
    if (renamex_np(temporary.c_str(), final.c_str(), RENAME_EXCL) != 0) {
        return std::unexpected(Error{ErrorCode::permanent_io, native_error(errno)});
    }
    return {};
#else
    return std::unexpected(Error{
        ErrorCode::unsupported,
        "atomic no-replace publication is unsupported on this platform",
    });
#endif
}

domain::Result<void> replace_file(
    const std::filesystem::path& temporary,
    const std::filesystem::path& final
) {
#ifdef _WIN32
    if (!MoveFileExW(
            temporary.c_str(),
            final.c_str(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH
        )) {
        return std::unexpected(Error{
            ErrorCode::permanent_io,
            windows_failure("MoveFileExW", temporary) + "; destination " + final.string(),
        });
    }
    return {};
#else
    if (rename(temporary.c_str(), final.c_str()) != 0) {
        return std::unexpected(Error{ErrorCode::permanent_io, native_error(errno)});
    }
    return {};
#endif
}

}
