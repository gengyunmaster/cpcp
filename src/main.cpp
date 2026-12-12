#include "cli/app.hpp"
#include "platform/console.hpp"

#include <exception>
#include <iostream>

int main(int argc, char** argv) {
    auto console_output_code_page = cpcp::platform::ScopedConsoleOutputCodePage::use_utf8();
    if (!console_output_code_page) {
        std::cerr << "Error: " << console_output_code_page.error().message << '\n';
        return 1;
    }
    try {
        return cpcp::cli::run(argc, argv);
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n';
        return 1;
    } catch (...) {
        std::cerr << "Error: unknown internal error\n";
        return 1;
    }
}
