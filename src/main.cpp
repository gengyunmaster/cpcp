#include "cli/app.hpp"
#include "platform/command_line.hpp"
#include "platform/console.hpp"

#include <exception>
#include <iostream>

int main(int argc, char** argv) {
    auto console_output_code_page = cpcp::platform::ScopedConsoleOutputCodePage::use_utf8();
    if (!console_output_code_page) {
        std::cerr << "Error: " << console_output_code_page.error().message << '\n';
        return 1;
    }
    auto command_line = cpcp::platform::CommandLine::capture(argc, argv);
    if (!command_line) {
        std::cerr << "Error: " << command_line.error().message << '\n';
        return 1;
    }
    try {
        return cpcp::cli::run(command_line->count(), command_line->values());
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n';
        return 1;
    } catch (...) {
        std::cerr << "Error: unknown internal error\n";
        return 1;
    }
}
