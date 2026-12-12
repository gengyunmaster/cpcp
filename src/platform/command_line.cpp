#include "platform/command_line.hpp"

#include <limits>
#include <string>

#ifdef _WIN32
#include <windows.h>
#include <shellapi.h>

#include <memory>
#include <string_view>
#include <utility>
#endif

namespace cpcp::platform {

namespace {

#ifdef _WIN32
struct WideArgumentsDeleter {
    void operator()(wchar_t** arguments) const noexcept {
        if (arguments != nullptr) {
            LocalFree(arguments);
        }
    }
};

domain::Result<std::string> utf8_argument(std::wstring_view value) {
    if (value.empty()) {
        return std::string{};
    }
    if (value.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        return std::unexpected(domain::Error{
            domain::ErrorCode::usage,
            "command-line argument is too long",
        });
    }
    const auto wide_size = static_cast<int>(value.size());
    const auto size = WideCharToMultiByte(
        CP_UTF8,
        WC_ERR_INVALID_CHARS,
        value.data(),
        wide_size,
        nullptr,
        0,
        nullptr,
        nullptr
    );
    if (size <= 0) {
        return std::unexpected(domain::Error{
            domain::ErrorCode::usage,
            "command-line argument is not valid UTF-16",
        });
    }
    std::string result(static_cast<std::size_t>(size), '\0');
    const auto converted = WideCharToMultiByte(
        CP_UTF8,
        WC_ERR_INVALID_CHARS,
        value.data(),
        wide_size,
        result.data(),
        size,
        nullptr,
        nullptr
    );
    if (converted != size) {
        return std::unexpected(domain::Error{
            domain::ErrorCode::usage,
            "could not convert a command-line argument to UTF-8",
        });
    }
    return result;
}
#endif

}

domain::Result<CommandLine> CommandLine::capture(int argc, char** argv) {
    CommandLine result;
#ifndef _WIN32
    result.argc_ = argc;
    result.argv_ = argv;
    return result;
#else
    static_cast<void>(argc);
    static_cast<void>(argv);
    int count = 0;
    auto* raw = CommandLineToArgvW(GetCommandLineW(), &count);
    if (raw == nullptr) {
        return std::unexpected(domain::Error{
            domain::ErrorCode::permanent_io,
            "CommandLineToArgvW failed with Windows error " + std::to_string(GetLastError()),
        });
    }
    std::unique_ptr<wchar_t*[], WideArgumentsDeleter> arguments(raw);
    result.arguments_.reserve(static_cast<std::size_t>(count));
    for (int index = 0; index < count; ++index) {
        auto converted = utf8_argument(arguments[static_cast<std::size_t>(index)]);
        if (!converted) {
            return std::unexpected(converted.error());
        }
        result.arguments_.push_back(std::move(*converted));
    }
    return result;
#endif
}

int CommandLine::count() const {
#ifdef _WIN32
    return static_cast<int>(arguments_.size());
#else
    return argc_;
#endif
}

char** CommandLine::values() {
#ifdef _WIN32
    pointers_.clear();
    pointers_.reserve(arguments_.size() + 1);
    for (auto& argument : arguments_) {
        pointers_.push_back(argument.data());
    }
    pointers_.push_back(nullptr);
    return pointers_.data();
#else
    return argv_;
#endif
}

}
