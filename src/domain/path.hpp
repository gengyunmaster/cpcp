#pragma once

#include <string>
#include <string_view>

namespace cpcp::domain {

bool valid_snapshot_path(std::string_view path, bool allow_empty);
bool safe_windows_component(std::string_view component);
std::string sanitize_path_component(std::string_view component);

}