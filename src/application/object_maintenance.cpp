#include "application/object_maintenance.hpp"

#include "platform/binary_file.hpp"

#include <system_error>

namespace cpcp::application::maintenance {

domain::Result<void> move_to_grace_area(
    const std::filesystem::path& source,
    const std::filesystem::path& target
) {
    const bool needs_move = source != target;
    if (needs_move) {
        const auto moved = platform::publish_no_replace(source, target);
        if (!moved) {
            return moved;
        }
    }

    std::error_code error;
    std::filesystem::last_write_time(target, std::filesystem::file_time_type::clock::now(), error);
    if (error) {
        return std::unexpected(domain::Error{
            domain::ErrorCode::permanent_io,
            "could not start the retention grace period: " + error.message(),
        });
    }
    auto file = platform::BinaryFile::open_read_write(target);
    if (!file) {
        return std::unexpected(file.error());
    }
    const auto flushed = file->flush();
    if (!flushed) {
        return flushed;
    }
    const auto closed = file->close();
    if (!closed) {
        return closed;
    }
    if (needs_move) {
        const auto synced = platform::sync_directory(source.parent_path());
        if (!synced) {
            return synced;
        }
    }
    return platform::sync_directory(target.parent_path());
}

}
