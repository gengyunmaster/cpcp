#include "application/progress.hpp"

#include <array>
#include <iomanip>
#include <ostream>
#include <sstream>
#include <utility>

namespace cpcp::application {

namespace {

std::string format_bytes(double bytes) {
    constexpr std::array<std::string_view, 6> units{"B", "KiB", "MiB", "GiB", "TiB", "PiB"};
    std::size_t unit = 0;
    while (bytes >= 1024.0 && unit + 1 < units.size()) {
        bytes /= 1024.0;
        ++unit;
    }
    if (unit == 0) {
        return std::to_string(static_cast<std::uint64_t>(bytes)) + " B";
    }
    std::ostringstream text;
    text << std::fixed << std::setprecision(1) << bytes << ' ' << units[unit];
    return text.str();
}

}

ProgressReporter::ProgressReporter(
    bool enabled,
    std::ostream& output,
    std::chrono::milliseconds minimum_interval
) : output_(&output),
    enabled_(enabled),
    minimum_interval_(minimum_interval),
    started_(std::chrono::steady_clock::now()) {
}

ProgressReporter::ProgressReporter(ProgressReporter&& other) noexcept
    : output_(nullptr), enabled_(false), minimum_interval_(0) {
    transfer(other);
}

ProgressReporter& ProgressReporter::operator=(ProgressReporter&& other) noexcept {
    if (this != &other) {
        finish_line();
        transfer(other);
    }
    return *this;
}

ProgressReporter::~ProgressReporter() noexcept {
    finish_line();
}

void ProgressReporter::transfer(ProgressReporter& other) noexcept {
    output_ = std::exchange(other.output_, nullptr);
    enabled_ = std::exchange(other.enabled_, false);
    minimum_interval_ = other.minimum_interval_;
    started_ = other.started_;
    rendered_at_ = other.rendered_at_;
    stage_ = std::move(other.stage_);
    files_ = other.files_;
    bytes_ = other.bytes_;
    rendered_length_ = other.rendered_length_;
    rendered_ = std::exchange(other.rendered_, false);
    completed_ = std::exchange(other.completed_, true);
}

void ProgressReporter::set_stage(std::string_view stage) {
    stage_ = std::string(stage);
    render(true);
}

void ProgressReporter::update(std::uint64_t files, std::uint64_t bytes) {
    files_ = files;
    bytes_ = bytes;
    render(false);
}

void ProgressReporter::advance(std::uint64_t files, std::uint64_t bytes) {
    files_ += files;
    bytes_ += bytes;
    render(false);
}

void ProgressReporter::complete() {
    render(true);
    finish_line();
}

void ProgressReporter::render(bool force) {
    if (!enabled_ || output_ == nullptr) {
        return;
    }
    const auto now = std::chrono::steady_clock::now();
    if (!force && rendered_ && now - rendered_at_ < minimum_interval_) {
        return;
    }
    const auto elapsed = std::chrono::duration<double>(now - started_).count();
    const auto rate = elapsed > 0.0 ? static_cast<double>(bytes_) / elapsed : 0.0;
    std::ostringstream line;
    line << stage_ << ": " << files_ << " files, " << format_bytes(static_cast<double>(bytes_))
         << ", " << format_bytes(rate) << "/s";
    auto text = line.str();
    if (text.size() < rendered_length_) {
        text.append(rendered_length_ - text.size(), ' ');
    }
    *output_ << '\r' << text;
    output_->flush();
    rendered_at_ = now;
    rendered_length_ = text.size();
    rendered_ = true;
    completed_ = false;
}

void ProgressReporter::finish_line() noexcept {
    if (!rendered_ || completed_ || output_ == nullptr) {
        return;
    }
    *output_ << '\n';
    output_->flush();
    completed_ = true;
}

}
