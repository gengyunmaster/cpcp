#pragma once

#include "domain/result.hpp"

#include <nlohmann/json.hpp>

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string>

namespace cpcp::domain {

struct JsonLimits {
    std::size_t bytes = 1024 * 1024;
    std::size_t depth = 16;
    std::size_t string = 4096;
};

Result<nlohmann::json> parse_bounded_json(
    std::span<const std::byte> input,
    const JsonLimits& limits = {}
);

Result<std::string> json_string(const nlohmann::json& value);
Result<std::uint64_t> json_unsigned(const nlohmann::json& value);
Result<std::int64_t> json_signed_string(const nlohmann::json& value);
Result<std::uint64_t> json_unsigned_string(const nlohmann::json& value);

template<std::unsigned_integral T>
Result<T> json_unsigned_as(const nlohmann::json& value) {
    const auto parsed = json_unsigned(value);
    if (!parsed) {
        return std::unexpected(parsed.error());
    }
    if (*parsed > std::numeric_limits<T>::max()) {
        return fail<T>(ErrorCode::integrity, "JSON integer exceeds its destination range");
    }
    return static_cast<T>(*parsed);
}

}
