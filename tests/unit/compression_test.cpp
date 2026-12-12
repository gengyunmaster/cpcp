#include "domain/compression.hpp"
#include "repository/snapshot.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <string>

namespace {

TEST_CASE("reusable zstd contexts preserve configured compression levels") {
    const std::string input(16 * 1024, 'z');
    const auto bytes = std::as_bytes(std::span(input));
    auto compressor = cpcp::domain::ZstdCompressor::create(3).value();
    const auto first = compressor.compress(bytes).value();
    const auto second = compressor.compress(bytes).value();
    REQUIRE(first == cpcp::domain::compress_zstd(bytes, 3).value());
    REQUIRE(second == first);

    auto maximum = cpcp::domain::ZstdCompressor::create(
        cpcp::domain::max_compression_level()
    ).value();
    const auto compressed = maximum.compress(bytes).value();
    const auto restored = cpcp::domain::decompress_zstd(compressed, input.size()).value();
    REQUIRE(std::ranges::equal(restored, bytes));

    REQUIRE_FALSE(cpcp::domain::ZstdCompressor::create(0));
    REQUIRE_FALSE(cpcp::domain::ZstdCompressor::create(
        cpcp::domain::max_compression_level() + 1
    ));
}

TEST_CASE("compression rule validation rejects invalid patterns and limits") {
    cpcp::domain::CompressionRule rule{"\\.txt$", {}};
    REQUIRE(cpcp::domain::validate_compression_rules({rule}));
    rule.pattern = "[";
    REQUIRE_FALSE(cpcp::domain::validate_compression_rules({rule}));
    rule.pattern = "";
    REQUIRE_FALSE(cpcp::domain::validate_compression_rules({rule}));
    rule.pattern = ".*";
    std::vector<cpcp::domain::CompressionRule> too_many(
        cpcp::domain::max_compression_rules + 1,
        rule
    );
    REQUIRE_FALSE(cpcp::domain::validate_compression_rules(too_many));
}

TEST_CASE("legacy snapshot headers use the historical compression default") {
    const auto document = nlohmann::json{
        {"schema", "cpcp.snapshot-header.v1"},
        {"created_at", {{"seconds", "0"}, {"nanoseconds", 0}}},
        {"tool_version", "0.1.0"},
        {"has_parent", false},
    };
    const auto text = document.dump();
    const auto bytes = std::as_bytes(std::span(text));
    const auto header = cpcp::repository::parse_snapshot_header(cpcp::storage::SpoolRecord{
        cpcp::crypto::RecordType::snapshot_header,
        cpcp::domain::Bytes(bytes.begin(), bytes.end()),
    }).value();
    REQUIRE(header.compression.mode == cpcp::domain::CompressionMode::automatic);
    REQUIRE(header.compression.level == cpcp::domain::legacy_compression_level);
    REQUIRE(header.compression_rules.empty());
}

}
