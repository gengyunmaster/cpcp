#include "domain/path.hpp"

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