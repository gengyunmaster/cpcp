#pragma once

#include "application/inspection_service.hpp"
#include "domain/encoding.hpp"

#include <optional>
#include <string>
#include <string_view>

namespace cpcp::cli {

struct RootSelector {
    std::optional<std::uint32_t> index;
    std::optional<std::string> label;
};

domain::Result<application::SnapshotRequest> parse_snapshot_request(std::string_view selector);
domain::Result<RootSelector> parse_root_selector(std::string_view selector);
domain::Result<domain::Uuid> parse_session_id(std::string_view text);

}
