#include "application/progress.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <sstream>
#include <string>
#include <utility>

TEST_CASE("disabled progress produces no output") {
    std::ostringstream output;
    cpcp::application::ProgressReporter progress(false, output, std::chrono::milliseconds{0});
    progress.set_stage("Scanning");
    progress.update(100, 1024);
    progress.complete();
    REQUIRE(output.str().empty());
}

TEST_CASE("progress reports stages, totals, throughput, and a clean final line") {
    std::ostringstream output;
    cpcp::application::ProgressReporter progress(true, output, std::chrono::milliseconds{0});
    progress.set_stage("Scanning");
    progress.update(2, 1024);
    progress.advance(1, 1024);
    progress.complete();
    const auto text = output.str();
    REQUIRE(text.contains("Scanning"));
    REQUIRE(text.contains("3 files"));
    REQUIRE(text.contains("2.0 KiB"));
    REQUIRE(text.contains("/s"));
    REQUIRE(text.ends_with('\n'));
}

TEST_CASE("moving progress preserves output ownership") {
    std::ostringstream output;
    {
        cpcp::application::ProgressReporter original(true, output, std::chrono::milliseconds{0});
        original.set_stage("Restoring");
        cpcp::application::ProgressReporter moved(std::move(original));
        moved.complete();
    }
    REQUIRE(output.str().contains("Restoring"));
    REQUIRE(output.str().ends_with('\n'));
}
