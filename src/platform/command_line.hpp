#pragma once

#include "domain/result.hpp"

#ifdef _WIN32
#include <string>
#include <vector>
#endif

namespace cpcp::platform {

class CommandLine {
public:
    static domain::Result<CommandLine> capture(int argc, char** argv);

    CommandLine(const CommandLine&) = delete;
    CommandLine& operator=(const CommandLine&) = delete;
    CommandLine(CommandLine&&) noexcept = default;
    CommandLine& operator=(CommandLine&&) noexcept = default;

    int count() const;
    char** values();

private:
    CommandLine() = default;

#ifdef _WIN32
    std::vector<std::string> arguments_;
    std::vector<char*> pointers_;
#else
    int argc_ = 0;
    char** argv_ = nullptr;
#endif
};

}
