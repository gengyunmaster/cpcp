#include "cli/parsing.hpp"

#include <charconv>

namespace cpcp::cli {

domain::Result<application::SnapshotRequest> parse_snapshot_request(std::string_view selector) {
    application::SnapshotRequest request;
    if (selector == "latest") {
        return request;
    }
    if (selector == "latest-complete") {
        request.latest_complete = true;
        return request;
    }
    std::uint64_t generation = 0;
    const auto parsed = std::from_chars(selector.data(), selector.data() + selector.size(), generation);
    if (selector.empty() || parsed.ec != std::errc{} || parsed.ptr != selector.data() + selector.size()) {
        return std::unexpected(domain::Error{domain::ErrorCode::usage, "invalid snapshot generation"});
    }
    request.generation = generation;
    return request;
}

domain::Result<RootSelector> parse_root_selector(std::string_view selector) {
    RootSelector result;
    if (selector.empty()) {
        return result;
    }
    if (selector.starts_with("label:") && selector.size() > 6) {
        result.label = std::string(selector.substr(6));
        return result;
    }
    if (!selector.starts_with("index:")) {
        return std::unexpected(domain::Error{
            domain::ErrorCode::usage,
            "root selector must use index:<n> or label:<name>",
        });
    }
    std::uint32_t index = 0;
    const auto* first = selector.data() + 6;
    const auto* last = selector.data() + selector.size();
    const auto parsed = std::from_chars(first, last, index);
    if (parsed.ec != std::errc{} || parsed.ptr != last) {
        return std::unexpected(domain::Error{domain::ErrorCode::usage, "invalid root index"});
    }
    result.index = index;
    return result;
}

domain::Result<domain::Uuid> parse_session_id(std::string_view text) {
    const auto session = domain::hex_decode<16>(text);
    if (!session) {
        return std::unexpected(domain::Error{
            domain::ErrorCode::usage,
            "session ID must contain exactly 32 hexadecimal characters",
        });
    }
    return *session;
}

}
