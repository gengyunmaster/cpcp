#include "storage/simulated_filesystem.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace {

using cpcp::storage::SimulatedFilesystem;

SimulatedFilesystem::Bytes payload() {
    const std::string text = "complete chunk";
    SimulatedFilesystem::Bytes result;
    for (const char value : text) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(value)));
    }
    return result;
}

SimulatedFilesystem::Bytes text_bytes(std::string_view text) {
    SimulatedFilesystem::Bytes result;
    result.reserve(text.size());
    for (const char value : text) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(value)));
    }
    return result;
}

SimulatedFilesystem snapshot_commit_model(int stage) {
    const auto previous = text_bytes("previous committed summary");
    const auto main = text_bytes("complete main manifest");
    const auto summary = text_bytes("authenticated summary");
    SimulatedFilesystem fs;
    REQUIRE(fs.write_file("/previous.summary", previous));
    REQUIRE(fs.sync_file("/previous.summary"));
    REQUIRE(fs.sync_directory("/"));
    REQUIRE(fs.clean_shutdown());

    REQUIRE(fs.write_file("/snapshot.main.part", main));
    if (stage == 0) {
        return fs;
    }
    REQUIRE(fs.sync_file("/snapshot.main.part"));
    if (stage == 1) {
        return fs;
    }
    REQUIRE(fs.publish_no_replace("/snapshot.main.part", "/snapshot.main"));
    if (stage == 2) {
        return fs;
    }
    REQUIRE(fs.sync_directory("/"));
    if (stage == 3) {
        return fs;
    }
    REQUIRE(fs.write_file("/snapshot.summary.part", summary));
    REQUIRE(fs.sync_file("/snapshot.summary.part"));
    if (stage == 4) {
        return fs;
    }
    REQUIRE(fs.publish_no_replace("/snapshot.summary.part", "/snapshot.summary"));
    if (stage == 5) {
        return fs;
    }
    REQUIRE(fs.sync_directory("/"));
    return fs;
}

void check_snapshot_commit(const SimulatedFilesystem& fs) {
    const auto previous = text_bytes("previous committed summary");
    const auto main = text_bytes("complete main manifest");
    const auto summary = text_bytes("authenticated summary");
    REQUIRE(fs.durable_read("/previous.summary").value() == previous);

    if (!fs.durable_exists("/snapshot.summary")) {
        return;
    }
    const auto stored_summary = fs.durable_read("/snapshot.summary").value();
    if (stored_summary != summary) {
        REQUIRE(stored_summary.empty());
        return;
    }
    REQUIRE(fs.durable_exists("/snapshot.main"));
    const auto stored_main = fs.durable_read("/snapshot.main").value();
    REQUIRE((stored_main.empty() || stored_main == main));
}

void check_commit_subsets(int stage) {
    auto model = snapshot_commit_model(stage);
    const auto pending = model.pending_operation_count();
    const auto schedules = std::size_t{1} << pending;
    for (std::size_t mask = 0; mask < schedules; ++mask) {
        std::vector<std::size_t> order;
        for (std::size_t index = 0; index < pending; ++index) {
            if ((mask & (std::size_t{1} << index)) != 0) {
                order.push_back(index);
            }
        }
        auto fs = model;
        REQUIRE(fs.crash(order));
        check_snapshot_commit(fs);
    }
}

TEST_CASE("all small persistence orders preserve the publication state machine") {
    const auto expected = payload();

    for (unsigned int mask = 0; mask < 4; ++mask) {
        for (unsigned int reverse = 0; reverse < 2; ++reverse) {
            SimulatedFilesystem fs;
            REQUIRE(fs.write_file("/tmp.part", expected));
            REQUIRE(fs.sync_file("/tmp.part"));
            REQUIRE(fs.publish_no_replace("/tmp.part", "/chunk"));
            REQUIRE(fs.sync_directory("/"));

            std::vector<std::size_t> order;
            const std::size_t first = reverse == 0 ? 0 : 1;
            const std::size_t second = reverse == 0 ? 1 : 0;
            if ((mask & (1U << first)) != 0) {
                order.push_back(first);
            }
            if ((mask & (1U << second)) != 0) {
                order.push_back(second);
            }
            REQUIRE(fs.crash(order));

            const bool directory_persisted = (mask & 2U) != 0;
            const bool data_persisted = (mask & 1U) != 0;
            REQUIRE(fs.durable_exists("/chunk") == directory_persisted);
            if (directory_persisted) {
                const auto actual = fs.durable_read("/chunk").value();
                if (data_persisted) {
                    REQUIRE(actual == expected);
                } else {
                    REQUIRE(actual.empty());
                }
            }
        }
    }
}

TEST_CASE("snapshot commit model survives every small crash subset") {
    for (int stage = 0; stage <= 6; ++stage) {
        check_commit_subsets(stage);
    }
}

TEST_CASE("snapshot commit model retains main publication before summary under reordering") {
    const auto model = snapshot_commit_model(6);
    const auto pending = model.pending_operation_count();
    const auto schedules = std::size_t{1} << pending;
    for (std::size_t mask = 0; mask < schedules; ++mask) {
        std::vector<std::size_t> order;
        for (std::size_t index = 0; index < pending; ++index) {
            if ((mask & (std::size_t{1} << index)) != 0) {
                order.push_back(index);
            }
        }
        do {
            auto fs = model;
            REQUIRE(fs.crash(order));
            check_snapshot_commit(fs);
        } while (std::next_permutation(order.begin(), order.end()));
    }
}

}
