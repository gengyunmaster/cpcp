#pragma once

#include "domain/result.hpp"

#include <filesystem>

namespace cpcp::application::maintenance {

domain::Result<void> move_to_grace_area(
    const std::filesystem::path& source,
    const std::filesystem::path& target
);

}
