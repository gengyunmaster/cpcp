#include "domain/strict_json.hpp"

#include <nlohmann/json.hpp>

#include <charconv>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace cpcp::domain {

namespace {

class Validator : public nlohmann::json_sax<nlohmann::json> {
public:
    explicit Validator(const JsonLimits& limits) : limits_(limits) {
    }

    bool null() override { return true; }
    bool boolean(bool) override { return true; }
    bool number_integer(number_integer_t) override { return true; }
    bool number_unsigned(number_unsigned_t) override { return true; }
    bool number_float(number_float_t, const string_t&) override { return true; }

    bool string(string_t& value) override {
        return value.size() <= limits_.string;
    }

    bool binary(binary_t& value) override {
        return value.size() <= limits_.string;
    }

    bool start_object(std::size_t) override {
        if (++depth_ > limits_.depth) {
            return false;
        }
        keys_.emplace_back();
        return true;
    }

    bool end_object() override {
        if (depth_ > 0) {
            --depth_;
        }
        if (!keys_.empty()) {
            keys_.pop_back();
        }
        return true;
    }

    bool start_array(std::size_t) override {
        return ++depth_ <= limits_.depth;
    }

    bool end_array() override {
        if (depth_ > 0) {
            --depth_;
        }
        return true;
    }

    bool key(string_t& value) override {
        if (keys_.empty() || value.size() > limits_.string) {
            return false;
        }
        return keys_.back().insert(value).second;
    }

    bool parse_error(
        std::size_t position,
        const std::string& last_token,
        const nlohmann::json::exception& exception
    ) override {
        position_ = position;
        token_ = last_token;
        message_ = exception.what();
        return false;
    }

    std::size_t position_ = 0;
    std::string token_;
    std::string message_;

private:
    JsonLimits limits_;
    std::size_t depth_ = 0;
    std::vector<std::unordered_set<std::string>> keys_;
};

}

Result<nlohmann::json> parse_bounded_json(
    std::span<const std::byte> input,
    const JsonLimits& limits
) {
    if (input.size() > limits.bytes) {
        return fail<nlohmann::json>(ErrorCode::integrity, "JSON input exceeds the size limit");
    }

    Validator validator(limits);
    const std::string text{
        reinterpret_cast<const char*>(input.data()),
        input.size(),
    };
    if (!nlohmann::json::sax_parse(text, &validator)) {
        return fail<nlohmann::json>(
            ErrorCode::integrity,
            "invalid, nested, or duplicate-key JSON: " + validator.message_
        );
    }

    try {
        return nlohmann::json::parse(text);
    } catch (const nlohmann::json::exception& error) {
        return fail<nlohmann::json>(ErrorCode::integrity, error.what());
    }
}

Result<std::string> json_string(const nlohmann::json& value) {
    if (!value.is_string()) {
        return fail<std::string>(ErrorCode::integrity, "expected a JSON string");
    }
    return value.get<std::string>();
}

Result<std::uint64_t> json_unsigned(const nlohmann::json& value) {
    if (!value.is_number_unsigned()) {
        return fail<std::uint64_t>(ErrorCode::integrity, "expected a nonnegative JSON integer");
    }
    return value.get<std::uint64_t>();
}

namespace {

template<typename T>
Result<T> parse_canonical_decimal(const nlohmann::json& value, std::string_view description) {
    const auto text = json_string(value);
    if (!text) {
        return std::unexpected(text.error());
    }
    T result = 0;
    const auto parsed = std::from_chars(text->data(), text->data() + text->size(), result);
    if (text->empty() || parsed.ec != std::errc{} || parsed.ptr != text->data() + text->size()
        || std::to_string(result) != *text) {
        return fail<T>(ErrorCode::integrity, "invalid or non-canonical " + std::string(description));
    }
    return result;
}

}

Result<std::uint64_t> json_unsigned_string(const nlohmann::json& value) {
    return parse_canonical_decimal<std::uint64_t>(value, "unsigned decimal string");
}

Result<std::int64_t> json_signed_string(const nlohmann::json& value) {
    return parse_canonical_decimal<std::int64_t>(value, "signed decimal string");
}

}
