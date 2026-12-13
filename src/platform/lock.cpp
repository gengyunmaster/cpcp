#include "platform/lock.hpp"

#include "platform/binary_file.hpp"

#include <cerrno>
#include <string>
#include <utility>

#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#endif

namespace cpcp::platform {

using domain::Error;
using domain::ErrorCode;

FileLock::FileLock(std::intptr_t handle) : handle_(handle) {
}

domain::Result<FileLock> FileLock::acquire(
    const std::filesystem::path& path,
    LockMode mode,
    bool create_if_missing
) {
    std::error_code error;
    const auto exists = std::filesystem::exists(path, error);
    if (error) {
        return std::unexpected(Error{ErrorCode::permanent_io, error.message()});
    }
    if (!exists) {
        if (!create_if_missing) {
            return std::unexpected(Error{ErrorCode::permanent_io, "repository lock file is missing: " + path.string()});
        }
        auto created = BinaryFile::create_new(path);
        if (created) {
            const auto closed = created->close();
            if (!closed) {
                return std::unexpected(closed.error());
            }
        } else if (!std::filesystem::exists(path, error) || error) {
            return std::unexpected(created.error());
        }
    }
#ifdef _WIN32
    HANDLE handle = CreateFileW(
        path.c_str(),
        mode == LockMode::shared ? GENERIC_READ : GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr
    );
    if (handle == INVALID_HANDLE_VALUE) {
        const auto error = GetLastError();
        return std::unexpected(Error{
            ErrorCode::permanent_io,
            "cannot open repository lock " + path.string()
                + " with Windows error " + std::to_string(error),
        });
    }
    FileLock result(reinterpret_cast<std::intptr_t>(handle));
    const DWORD flags = mode == LockMode::exclusive ? LOCKFILE_EXCLUSIVE_LOCK : 0;
    if (!LockFileEx(
            handle,
            flags | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            MAXDWORD,
            MAXDWORD,
            &result.overlapped_
        )) {
        const auto error = GetLastError();
        CloseHandle(handle);
        if (error == ERROR_LOCK_VIOLATION) {
            return std::unexpected(Error{ErrorCode::lock_busy, "repository is locked"});
        }
        return std::unexpected(Error{
            ErrorCode::permanent_io,
            "LockFileEx failed with error " + std::to_string(error),
        });
    }
    return result;
#else
    int flags = (mode == LockMode::shared ? O_RDONLY : O_RDWR) | O_CLOEXEC;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    const int handle = open(path.c_str(), flags);
    if (handle < 0) {
        return std::unexpected(Error{ErrorCode::permanent_io, "cannot open repository lock"});
    }
    const int operation = mode == LockMode::exclusive ? LOCK_EX : LOCK_SH;
    if (flock(handle, operation | LOCK_NB) != 0) {
        const auto lock_error = errno;
        close(handle);
        if (lock_error == EWOULDBLOCK) {
            return std::unexpected(Error{ErrorCode::lock_busy, "repository is locked"});
        }
        return std::unexpected(Error{
            ErrorCode::permanent_io,
            "cannot lock repository: " + std::generic_category().message(lock_error),
        });
    }
    return FileLock(handle);
#endif
}

FileLock::FileLock(FileLock&& other) noexcept
    : handle_(std::exchange(other.handle_, -1))
#ifdef _WIN32
    , overlapped_(std::exchange(other.overlapped_, OVERLAPPED{}))
#endif
{
}

FileLock& FileLock::operator=(FileLock&& other) noexcept {
    if (this != &other) {
        if (locked()) {
            std::ignore = release();
        }
        handle_ = std::exchange(other.handle_, -1);
#ifdef _WIN32
        overlapped_ = std::exchange(other.overlapped_, OVERLAPPED{});
#endif
    }
    return *this;
}

FileLock::~FileLock() {
    if (locked()) {
        std::ignore = release();
    }
}

domain::Result<void> FileLock::release() {
    if (!locked()) {
        return {};
    }
    const auto handle = std::exchange(handle_, -1);
#ifdef _WIN32
    const auto unlocked = UnlockFileEx(
        reinterpret_cast<HANDLE>(handle),
        0,
        MAXDWORD,
        MAXDWORD,
        &overlapped_
    );
    const auto closed = CloseHandle(reinterpret_cast<HANDLE>(handle));
    if (!unlocked || !closed) {
        return std::unexpected(Error{ErrorCode::permanent_io, "cannot release repository lock"});
    }
#else
    const auto unlocked = flock(static_cast<int>(handle), LOCK_UN) == 0;
    const auto closed = close(static_cast<int>(handle)) == 0;
    if (!unlocked || !closed) {
        return std::unexpected(Error{ErrorCode::permanent_io, "cannot release repository lock"});
    }
#endif
    return {};
}

bool FileLock::locked() const {
    return handle_ != -1;
}

domain::Result<RepositoryLocks> RepositoryLocks::backup(
    const std::filesystem::path& repository
) {
    RepositoryLocks result;
    auto lifecycle = FileLock::acquire(repository / "lock", LockMode::shared);
    if (!lifecycle) {
        return std::unexpected(lifecycle.error());
    }
    result.locks_.push_back(std::move(lifecycle).value());
    auto writer = FileLock::acquire(repository / "backup.lock", LockMode::exclusive);
    if (!writer) {
        return std::unexpected(writer.error());
    }
    result.locks_.push_back(std::move(writer).value());
    return result;
}

domain::Result<RepositoryLocks> RepositoryLocks::read(
    const std::filesystem::path& repository
) {
    RepositoryLocks result;
    auto lifecycle = FileLock::acquire(repository / "lock", LockMode::shared, false);
    if (!lifecycle) {
        return std::unexpected(lifecycle.error());
    }
    result.locks_.push_back(std::move(lifecycle).value());
    return result;
}

domain::Result<RepositoryLocks> RepositoryLocks::maintenance(
    const std::filesystem::path& repository
) {
    RepositoryLocks result;
    auto lifecycle = FileLock::acquire(repository / "lock", LockMode::exclusive);
    if (!lifecycle) {
        return std::unexpected(lifecycle.error());
    }
    result.locks_.push_back(std::move(lifecycle).value());
    auto writer = FileLock::acquire(repository / "backup.lock", LockMode::exclusive);
    if (!writer) {
        return std::unexpected(writer.error());
    }
    result.locks_.push_back(std::move(writer).value());
    return result;
}

}
