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

TEST_CASE("shared path text validation and glob matching are strict") {
    REQUIRE(cpcp::domain::valid_utf8("plain.txt"));
    REQUIRE(cpcp::domain::valid_utf8("\xf0\x9f\x98\x80"));
    REQUIRE_FALSE(cpcp::domain::valid_utf8("\xc0\xaf"));
    REQUIRE_FALSE(cpcp::domain::valid_utf8("\xed\xa0\x80"));
    REQUIRE(cpcp::domain::display_path("plain.txt") == "plain.txt");
    REQUIRE(cpcp::domain::display_path("\xff") == "hex:ff");
    REQUIRE(cpcp::domain::glob_match("*.txt", "directory/file.txt"));
    REQUIRE(cpcp::domain::glob_match("file?.txt", "file1.txt"));
    REQUIRE_FALSE(cpcp::domain::glob_match("file?.txt", "file12.txt"));
    REQUIRE_FALSE(cpcp::domain::glob_match("*.txt", "file.bin"));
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
