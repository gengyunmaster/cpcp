#include "domain/path.hpp"

#include <catch2/catch_test_macros.hpp>

TEST_CASE("snapshot paths use portable separators and components") {
    REQUIRE(cpcp::domain::valid_snapshot_path("directory/file.txt", false));
    REQUIRE(cpcp::domain::valid_snapshot_path("back\\slash.txt", false));
    REQUIRE(cpcp::domain::valid_snapshot_path("", true));
    REQUIRE_FALSE(cpcp::domain::valid_snapshot_path("", false));
    REQUIRE_FALSE(cpcp::domain::valid_snapshot_path("/absolute", false));
    REQUIRE_FALSE(cpcp::domain::valid_snapshot_path("C:/absolute", false));
    REQUIRE_FALSE(cpcp::domain::valid_snapshot_path("../escape", false));
    REQUIRE_FALSE(cpcp::domain::valid_snapshot_path("a//b", false));
    REQUIRE_FALSE(cpcp::domain::valid_snapshot_path("a/./b", false));
    REQUIRE_FALSE(cpcp::domain::valid_snapshot_path("a/", false));
    REQUIRE_FALSE(cpcp::domain::valid_snapshot_path(std::string("a\0b", 3), false));
}

TEST_CASE("portable component sanitization escapes rather than reinterprets") {
    REQUIRE(cpcp::domain::sanitize_path_component("CON") == "%43ON");
    REQUIRE(cpcp::domain::sanitize_path_component("trail.") == "trail%2E");
    REQUIRE(cpcp::domain::sanitize_path_component("a:b") == "a%3Ab");
    REQUIRE(cpcp::domain::sanitize_path_component("back\\slash") == "back%5Cslash");
    REQUIRE(cpcp::domain::sanitize_path_component("percent%") == "percent%25");
    REQUIRE_FALSE(cpcp::domain::safe_windows_component("CON.txt"));
    REQUIRE(cpcp::domain::safe_windows_component("normal.txt"));
}
