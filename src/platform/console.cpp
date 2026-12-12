#include "platform/console.hpp"

#include <iostream>
#include <string>
#include <utility>

#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace cpcp::platform {

ScopedConsoleOutputCodePage::ScopedConsoleOutputCodePage(unsigned int previous_code_page)
    : previous_code_page_(previous_code_page) {
}

domain::Result<ScopedConsoleOutputCodePage> ScopedConsoleOutputCodePage::use_utf8() {
#ifdef _WIN32
    const auto is_console = [](DWORD identifier) {
        const auto handle = GetStdHandle(identifier);
        DWORD mode = 0;
        return handle != nullptr && handle != INVALID_HANDLE_VALUE
            && GetConsoleMode(handle, &mode) != 0;
    };
    if (!is_console(STD_OUTPUT_HANDLE) && !is_console(STD_ERROR_HANDLE)) {
        return ScopedConsoleOutputCodePage{};
    }
    const auto previous = GetConsoleOutputCP();
    if (previous == 0) {
        return std::unexpected(domain::Error{
            domain::ErrorCode::permanent_io,
            "GetConsoleOutputCP failed with Windows error " + std::to_string(GetLastError()),
        });
    }
    if (previous == CP_UTF8) {
        return ScopedConsoleOutputCodePage{};
    }
    if (!SetConsoleOutputCP(CP_UTF8)) {
        return std::unexpected(domain::Error{
            domain::ErrorCode::permanent_io,
            "SetConsoleOutputCP failed with Windows error " + std::to_string(GetLastError()),
        });
    }
    return ScopedConsoleOutputCodePage(previous);
#else
    return ScopedConsoleOutputCodePage{};
#endif
}

ScopedConsoleOutputCodePage::ScopedConsoleOutputCodePage(ScopedConsoleOutputCodePage&& other) noexcept
    : previous_code_page_(std::exchange(other.previous_code_page_, 0)) {
}

ScopedConsoleOutputCodePage& ScopedConsoleOutputCodePage::operator=(ScopedConsoleOutputCodePage&& other) noexcept {
    if (this != &other) {
        restore();
        previous_code_page_ = std::exchange(other.previous_code_page_, 0);
    }
    return *this;
}

ScopedConsoleOutputCodePage::~ScopedConsoleOutputCodePage() {
    restore();
}

void ScopedConsoleOutputCodePage::restore() noexcept {
#ifdef _WIN32
    if (previous_code_page_ == 0) {
        return;
    }
    std::cout.flush();
    std::cerr.flush();
    SetConsoleOutputCP(previous_code_page_);
    previous_code_page_ = 0;
#endif
}

bool standard_error_is_terminal() {
#ifdef _WIN32
    const auto handle = GetStdHandle(STD_ERROR_HANDLE);
    DWORD mode = 0;
    return handle != nullptr && handle != INVALID_HANDLE_VALUE
        && GetConsoleMode(handle, &mode) != 0;
#else
    return isatty(STDERR_FILENO) == 1;
#endif
}

}
