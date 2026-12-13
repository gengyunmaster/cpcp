#pragma once

#include <string>
#include <string_view>

namespace cpcp::domain {

bool valid_utf8(std::string_view input);
std::string display_path(std::string_view path);
bool glob_match(std::string_view pattern, std::string_view text);
bool valid_snapshot_path(std::string_view path, bool allow_empty);
bool safe_windows_component(std::string_view component);
std::string sanitize_path_component(std::string_view component);

}