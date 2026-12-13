#pragma once

#include "domain/encoding.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace cpcp::domain {

struct NativeMetadata {
    bool has_creation_time = false;
    std::int64_t creation_seconds = 0;
    std::uint32_t creation_nanoseconds = 0;
    std::uint32_t attributes = 0;

    bool operator==(const NativeMetadata&) const = default;
};

struct ExtendedAttribute {
    std::string name;
    Bytes value;

    bool operator==(const ExtendedAttribute&) const = default;
};

struct ExtendedAttributeReport {
    std::vector<ExtendedAttribute> attributes;
    std::vector<std::string> warnings;

    bool operator==(const ExtendedAttributeReport&) const = default;
};

}
