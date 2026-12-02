#include "application/credentials.hpp"

#include "domain/encoding.hpp"
#include "platform/binary_file.hpp"

#include <array>
#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <span>
#include <string>
#include <utility>

#ifdef _WIN32
#include <windows.h>
#include <io.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

namespace cpcp::application {

using domain::Error;
using domain::ErrorCode;

namespace {

template<typename Function>
class ScopeExit {
public:
    explicit ScopeExit(Function function) : function_(std::move(function)) {
    }
    ~ScopeExit() {
        function_();
    }

private:
    Function function_;
};

template<typename Value>
void wipe(Value& value) {
    crypto::secure_zero(std::as_writable_bytes(std::span(value)));
}

domain::Result<crypto::SecretBytes> from_line(std::string line) {
    const auto cleanup = ScopeExit{[&] { wipe(line); }};
    if (!line.empty() && line.back() == '\n') {
        line.pop_back();
    }
    if (!line.empty() && line.back() == '\r') {
        line.pop_back();
    }
    if (line.empty() || line.size() > 1024
        || line.find_first_of("\r\n") != std::string::npos) {
        return std::unexpected(Error{ErrorCode::usage, "password must be one nonempty line"});
    }
    if (line.find('\0') != std::string::npos) {
        return std::unexpected(Error{ErrorCode::usage, "password cannot contain NUL"});
    }
    return crypto::SecretBytes::copy(std::as_bytes(std::span(line)));
}

domain::Result<crypto::SecretBytes> read_file(const std::filesystem::path& path) {
    auto file = platform::BinaryFile::open_read(path);
    if (!file) {
        return std::unexpected(file.error());
    }
#ifndef _WIN32
    const auto metadata = file->metadata();
    if (!metadata) {
        return std::unexpected(metadata.error());
    }
    if ((metadata->mode & 0077U) != 0) {
        return std::unexpected(Error{
            ErrorCode::usage,
            "password file permissions allow group or other access",
        });
    }
#endif

    std::string line;
    std::array<char, 1026> buffer{};
    const auto cleanup = ScopeExit{[&] {
        wipe(line);
        wipe(buffer);
    }};
    while (true) {
        const auto count = file->read_some(
            std::span<std::byte>(reinterpret_cast<std::byte*>(buffer.data()), buffer.size())
        );
        if (!count) {
            return std::unexpected(count.error());
        }
        if (*count == 0) {
            break;
        }
        line.append(buffer.data(), *count);
        if (line.size() > 1026) {
            return std::unexpected(Error{ErrorCode::usage, "password exceeds 1024 bytes"});
        }
    }
    return from_line(std::move(line));
}

domain::Result<crypto::SecretBytes> read_descriptor(int descriptor) {
    std::string line;
    std::array<char, 1026> buffer{};
    const auto cleanup = ScopeExit{[&] {
        wipe(line);
        wipe(buffer);
    }};
    while (true) {
#ifdef _WIN32
        const auto count = _read(descriptor, buffer.data(), static_cast<unsigned int>(buffer.size()));
#else
        ssize_t count = 0;
        do {
            count = ::read(descriptor, buffer.data(), buffer.size());
        } while (count < 0 && errno == EINTR);
#endif
        if (count < 0) {
            return std::unexpected(Error{ErrorCode::permanent_io, "could not read the inherited password descriptor"});
        }
        if (count == 0) {
            break;
        }
        line.append(buffer.data(), static_cast<std::size_t>(count));
        if (line.size() > 1026) {
            return std::unexpected(Error{ErrorCode::usage, "password exceeds 1024 bytes"});
        }
    }
    return from_line(std::move(line));
}

domain::Result<crypto::SecretBytes> read_prompt(std::string_view prompt) {
#ifndef _WIN32
    if (isatty(STDIN_FILENO) == 0) {
        return std::unexpected(Error{
            ErrorCode::usage,
            "password input is unavailable in non-interactive mode",
        });
    }
    termios original{};
    if (tcgetattr(STDIN_FILENO, &original) != 0) {
        return std::unexpected(Error{ErrorCode::permanent_io, "cannot read terminal settings"});
    }
    termios hidden = original;
    hidden.c_lflag &= ~static_cast<tcflag_t>(ECHO);
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &hidden) != 0) {
        return std::unexpected(Error{ErrorCode::permanent_io, "cannot disable terminal echo"});
    }
#else
    HANDLE console = GetStdHandle(STD_INPUT_HANDLE);
    DWORD original = 0;
    if (console == INVALID_HANDLE_VALUE || !GetConsoleMode(console, &original)) {
        return std::unexpected(Error{ErrorCode::usage, "password input requires a console or file"});
    }
    if (!SetConsoleMode(console, original & ~static_cast<DWORD>(ENABLE_ECHO_INPUT))) {
        return std::unexpected(Error{ErrorCode::permanent_io, "cannot disable console echo"});
    }
#endif

    std::cerr << prompt;
    std::string line;
    const auto cleanup = ScopeExit{[&] {
#ifndef _WIN32
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &original);
#else
        SetConsoleMode(console, original);
#endif
        wipe(line);
    }};
    char value = 0;
    while (line.size() <= 1026 && std::cin.get(value)) {
        line.push_back(value);
        if (value == '\n') {
            break;
        }
    }
    if (std::cin.bad()) {
        return std::unexpected(Error{ErrorCode::permanent_io, "could not read the password prompt"});
    }
    std::cerr << '\n';
    return from_line(std::move(line));
}

}

domain::Result<crypto::SecretBytes> read_password(
    const std::optional<std::filesystem::path>& password_file,
    bool allow_prompt,
    std::optional<int> password_fd
) {
    if (std::getenv("CI") != nullptr) {
        allow_prompt = false;
    }
    if (password_file && password_fd) {
        return std::unexpected(Error{ErrorCode::usage, "--password-file and --password-fd are mutually exclusive"});
    }
    if (password_fd) {
        return read_descriptor(*password_fd);
    }
    if (password_file) {
        return read_file(*password_file);
    }
    if (!allow_prompt) {
        return std::unexpected(Error{
            ErrorCode::usage,
            "use --password-file or --password-fd in non-interactive mode",
        });
    }
    return read_prompt("Password: ");
}

domain::Result<crypto::SecretBytes> read_password_prompt(
    const std::optional<std::filesystem::path>& password_file,
    bool allow_prompt,
    std::string_view prompt
) {
    if (std::getenv("CI") != nullptr) {
        allow_prompt = false;
    }
    if (password_file) {
        return read_file(*password_file);
    }
    if (!allow_prompt) {
        return std::unexpected(Error{
            ErrorCode::usage,
            "use --new-password-file in non-interactive mode",
        });
    }
    return read_prompt(prompt);
}

}
