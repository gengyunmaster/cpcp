#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iosfwd>
#include <string>
#include <string_view>

namespace cpcp::application {

class ProgressReporter {
public:
    ProgressReporter(
        bool enabled,
        std::ostream& output,
        std::chrono::milliseconds minimum_interval = std::chrono::milliseconds{200}
    );
    ProgressReporter(const ProgressReporter&) = delete;
    ProgressReporter& operator=(const ProgressReporter&) = delete;
    ProgressReporter(ProgressReporter&& other) noexcept;
    ProgressReporter& operator=(ProgressReporter&& other) noexcept;
    ~ProgressReporter() noexcept;

    void set_stage(std::string_view stage);
    void update(std::uint64_t files, std::uint64_t bytes);
    void advance(std::uint64_t files, std::uint64_t bytes);
    void complete();

private:
    void render(bool force);
    void transfer(ProgressReporter& other) noexcept;
    void finish_line() noexcept;

    std::ostream* output_;
    bool enabled_;
    std::chrono::milliseconds minimum_interval_;
    std::chrono::steady_clock::time_point started_;
    std::chrono::steady_clock::time_point rendered_at_{};
    std::string stage_ = "Working";
    std::uint64_t files_ = 0;
    std::uint64_t bytes_ = 0;
    std::size_t rendered_length_ = 0;
    bool rendered_ = false;
    bool completed_ = false;
};

}
