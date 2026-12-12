#pragma once

#include "domain/result.hpp"

namespace cpcp::platform {

class ScopedConsoleOutputCodePage {
public:
    static domain::Result<ScopedConsoleOutputCodePage> use_utf8();

    ScopedConsoleOutputCodePage(const ScopedConsoleOutputCodePage&) = delete;
    ScopedConsoleOutputCodePage& operator=(const ScopedConsoleOutputCodePage&) = delete;
    ScopedConsoleOutputCodePage(ScopedConsoleOutputCodePage&& other) noexcept;
    ScopedConsoleOutputCodePage& operator=(ScopedConsoleOutputCodePage&& other) noexcept;
    ~ScopedConsoleOutputCodePage();

private:
    ScopedConsoleOutputCodePage() = default;
    explicit ScopedConsoleOutputCodePage(unsigned int previous_code_page);

    void restore() noexcept;

    unsigned int previous_code_page_ = 0;
};

bool standard_error_is_terminal();

}
