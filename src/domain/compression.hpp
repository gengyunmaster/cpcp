#pragma once

#include "domain/encoding.hpp"
#include "domain/result.hpp"

#include <cstddef>
#include <span>
#include <string>
#include <vector>

struct ZSTD_CCtx_s;

namespace cpcp::domain {

inline constexpr int legacy_compression_level = 3;
inline constexpr int default_compression_level = 22;
inline constexpr std::size_t max_compression_rules = 64;
inline constexpr std::size_t max_compression_pattern_length = 512;

enum class CompressionMode {
    automatic,
    off,
};

struct CompressionOptions {
    CompressionMode mode = CompressionMode::automatic;
    int level = default_compression_level;

    bool operator==(const CompressionOptions&) const = default;
};

struct CompressionRule {
    std::string pattern;
    CompressionOptions compression;

    bool operator==(const CompressionRule&) const = default;
};

int max_compression_level();
Result<void> validate_compression_level(int level);
Result<void> validate_compression_options(const CompressionOptions& options);
Result<void> validate_compression_rules(const std::vector<CompressionRule>& rules);

class ZstdCompressor {
public:
    static Result<ZstdCompressor> create(int level);

    ZstdCompressor(const ZstdCompressor&) = delete;
    ZstdCompressor& operator=(const ZstdCompressor&) = delete;
    ZstdCompressor(ZstdCompressor&& other) noexcept;
    ZstdCompressor& operator=(ZstdCompressor&& other) noexcept;
    ~ZstdCompressor();

    Result<Bytes> compress(std::span<const std::byte> input);

private:
    explicit ZstdCompressor(ZSTD_CCtx_s* context);

    ZSTD_CCtx_s* context_ = nullptr;
};

Result<Bytes> compress_zstd(
    std::span<const std::byte> input,
    int level = legacy_compression_level
);
Result<Bytes> decompress_zstd(std::span<const std::byte> input, std::size_t expected_size);

}
