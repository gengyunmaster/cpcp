#include "domain/compression.hpp"

#include <zstd.h>

#include <string>
#include <regex>
#include <utility>

namespace cpcp::domain {

int max_compression_level() {
    return ZSTD_maxCLevel();
}

Result<void> validate_compression_level(int level) {
    if (level < 1 || level > max_compression_level()) {
        return fail<void>(
            ErrorCode::usage,
            "compression level must be between 1 and " + std::to_string(max_compression_level())
        );
    }
    return {};
}

Result<void> validate_compression_options(const CompressionOptions& options) {
    if (options.mode != CompressionMode::automatic && options.mode != CompressionMode::off) {
        return fail<void>(ErrorCode::usage, "invalid compression mode");
    }
    return validate_compression_level(options.level);
}

Result<void> validate_compression_rules(const std::vector<CompressionRule>& rules) {
    if (rules.size() > max_compression_rules) {
        return fail<void>(ErrorCode::usage, "at most 64 compression rules are allowed");
    }
    for (const auto& rule : rules) {
        if (rule.pattern.empty() || rule.pattern.size() > max_compression_pattern_length) {
            return fail<void>(ErrorCode::usage, "compression rule patterns must contain 1 to 512 bytes");
        }
        const auto valid = validate_compression_options(rule.compression);
        if (!valid) {
            return valid;
        }
        try {
            static_cast<void>(std::regex(
                rule.pattern,
                std::regex_constants::ECMAScript | std::regex_constants::optimize
            ));
        } catch (const std::regex_error&) {
            return fail<void>(ErrorCode::usage, "invalid compression rule regular expression");
        }
    }
    return {};
}

ZstdCompressor::ZstdCompressor(ZSTD_CCtx_s* context)
    : context_(context) {
}

Result<ZstdCompressor> ZstdCompressor::create(int level) {
    const auto valid = validate_compression_level(level);
    if (!valid) {
        return std::unexpected(valid.error());
    }
    auto* context = ZSTD_createCCtx();
    if (context == nullptr) {
        return fail<ZstdCompressor>(ErrorCode::internal, "could not allocate a zstd compression context");
    }
    const auto configured = ZSTD_CCtx_setParameter(context, ZSTD_c_compressionLevel, level);
    if (ZSTD_isError(configured) != 0) {
        ZSTD_freeCCtx(context);
        return fail<ZstdCompressor>(ErrorCode::internal, ZSTD_getErrorName(configured));
    }
    return ZstdCompressor(context);
}

ZstdCompressor::ZstdCompressor(ZstdCompressor&& other) noexcept
    : context_(std::exchange(other.context_, nullptr)) {
}

ZstdCompressor& ZstdCompressor::operator=(ZstdCompressor&& other) noexcept {
    if (this != &other) {
        ZSTD_freeCCtx(context_);
        context_ = std::exchange(other.context_, nullptr);
    }
    return *this;
}

ZstdCompressor::~ZstdCompressor() {
    ZSTD_freeCCtx(context_);
}

Result<Bytes> ZstdCompressor::compress(std::span<const std::byte> input) {
    if (context_ == nullptr) {
        return fail<Bytes>(ErrorCode::internal, "zstd compression context is not initialized");
    }
    const auto bound = ZSTD_compressBound(input.size());
    Bytes output(bound);
    const auto compressed = ZSTD_compress2(
        context_,
        output.data(),
        output.size(),
        input.data(),
        input.size()
    );
    if (ZSTD_isError(compressed) != 0) {
        return fail<Bytes>(ErrorCode::internal, ZSTD_getErrorName(compressed));
    }
    output.resize(compressed);
    return output;
}

Result<Bytes> compress_zstd(std::span<const std::byte> input, int level) {
    auto compressor = ZstdCompressor::create(level);
    if (!compressor) {
        return std::unexpected(compressor.error());
    }
    return compressor->compress(input);
}

Result<Bytes> decompress_zstd(std::span<const std::byte> input, std::size_t expected_size) {
    Bytes output(expected_size);
    const auto decompressed = ZSTD_decompress(
        output.data(),
        output.size(),
        input.data(),
        input.size()
    );
    if (ZSTD_isError(decompressed) != 0 || decompressed != expected_size) {
        return fail<Bytes>(ErrorCode::integrity, "invalid zstd payload or decompressed length");
    }
    return output;
}

}
