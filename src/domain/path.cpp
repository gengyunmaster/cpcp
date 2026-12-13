#include "domain/path.hpp"

#include "domain/encoding.hpp"

#include <algorithm>
#include <cctype>

namespace cpcp::domain {

namespace {

bool reserved_windows_component(std::string_view value) {
    const auto dot = value.find('.');
    auto base = std::string(value.substr(0, dot));
    std::ranges::transform(base, base.begin(), [](unsigned char character) {
        return static_cast<char>(std::toupper(character));
    });
    return base == "CON" || base == "PRN" || base == "AUX" || base == "NUL"
        || (base.size() == 4 && base.starts_with("COM") && base[3] >= '1' && base[3] <= '9')
        || (base.size() == 4 && base.starts_with("LPT") && base[3] >= '1' && base[3] <= '9');
}

}

bool valid_utf8(std::string_view input) {
    const auto* bytes = reinterpret_cast<const unsigned char*>(input.data());
    std::size_t index = 0;
    while (index < input.size()) {
        const auto first = bytes[index++];
        if (first <= 0x7f) {
            continue;
        }
        std::size_t continuation = 0;
        unsigned int codepoint = 0;
        unsigned int minimum = 0;
        if ((first & 0xe0) == 0xc0) {
            continuation = 1;
            codepoint = first & 0x1f;
            minimum = 0x80;
        } else if ((first & 0xf0) == 0xe0) {
            continuation = 2;
            codepoint = first & 0x0f;
            minimum = 0x800;
        } else if ((first & 0xf8) == 0xf0) {
            continuation = 3;
            codepoint = first & 0x07;
            minimum = 0x10000;
        } else {
            return false;
        }
        if (index + continuation > input.size()) {
            return false;
        }
        for (std::size_t count = 0; count < continuation; ++count) {
            const auto next = bytes[index++];
            if ((next & 0xc0) != 0x80) {
                return false;
            }
            codepoint = (codepoint << 6) | (next & 0x3f);
        }
        if (codepoint < minimum || codepoint > 0x10ffff
            || (codepoint >= 0xd800 && codepoint <= 0xdfff)) {
            return false;
        }
    }
    return true;
}

std::string display_path(std::string_view path) {
    if (valid_utf8(path)) {
        return std::string(path);
    }
    return "hex:" + hex_encode(std::as_bytes(std::span(path)));
}

bool glob_match(std::string_view pattern, std::string_view text) {
    std::size_t pattern_index = 0;
    std::size_t text_index = 0;
    std::size_t star = std::string_view::npos;
    std::size_t star_text = 0;
    while (text_index < text.size()) {
        if (pattern_index < pattern.size()
            && (pattern[pattern_index] == '?' || pattern[pattern_index] == text[text_index])) {
            ++pattern_index;
            ++text_index;
        } else if (pattern_index < pattern.size() && pattern[pattern_index] == '*') {
            star = pattern_index++;
            star_text = text_index;
        } else if (star != std::string_view::npos) {
            pattern_index = star + 1;
            text_index = ++star_text;
        } else {
            return false;
        }
    }
    while (pattern_index < pattern.size() && pattern[pattern_index] == '*') {
        ++pattern_index;
    }
    return pattern_index == pattern.size();
}

bool valid_snapshot_path(std::string_view path, bool allow_empty) {
    if (path.empty()) {
        return allow_empty;
    }
    if (path.front() == '/' || path.contains('\0')
        || (path.size() >= 2 && std::isalpha(static_cast<unsigned char>(path[0])) != 0
            && path[1] == ':' && (path.size() == 2 || path[2] == '/'))) {
        return false;
    }
    std::size_t begin = 0;
    while (begin <= path.size()) {
        const auto end = path.find('/', begin);
        const auto component = path.substr(begin, end == std::string_view::npos ? end : end - begin);
        if (component.empty() || component == "." || component == "..") {
            return false;
        }
        if (end == std::string_view::npos) {
            break;
        }
        begin = end + 1;
    }
    return true;
}

bool safe_windows_component(std::string_view component) {
    if (component.empty() || component == "." || component == ".."
        || component.front() == ' ' || component.back() == ' '
        || component.back() == '.') {
        return false;
    }
    if (reserved_windows_component(component)) {
        return false;
    }
    return std::ranges::none_of(component, [](unsigned char value) {
        return value < 32 || std::string_view("<>:\"/\\|?*").contains(static_cast<char>(value));
    });
}

std::string sanitize_path_component(std::string_view component) {
    std::string output;
    for (std::size_t index = 0; index < component.size(); ++index) {
        const auto value = static_cast<unsigned char>(component[index]);
        const bool trailing = index + 1 == component.size()
            && (value == '.' || value == ' ');
        if (value == '%' || value < 32 || trailing
            || std::string_view("<>:\"/\\|?*").contains(static_cast<char>(value))
            || (index == 0 && reserved_windows_component(component))) {
            constexpr char digits[] = "0123456789ABCDEF";
            output.push_back('%');
            output.push_back(digits[value >> 4U]);
            output.push_back(digits[value & 15U]);
        } else {
            output.push_back(static_cast<char>(value));
        }
    }
    return output.empty() ? "%00" : output;
}

}