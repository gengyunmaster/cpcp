#include <windows.h>

#include <array>
#include <cstddef>
#include <cstring>
#include <exception>
#include <filesystem>
#include <iostream>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <vector>

#ifndef PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE
#define PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE 0x00020016
#endif

namespace {

using PseudoConsole = void*;
using CreatePseudoConsoleFunction = HRESULT(WINAPI*)(
    COORD,
    HANDLE,
    HANDLE,
    DWORD,
    PseudoConsole*
);
using ClosePseudoConsoleFunction = void(WINAPI*)(PseudoConsole);

class UniqueHandle {
public:
    UniqueHandle() = default;
    explicit UniqueHandle(HANDLE handle) : value(handle) {
    }
    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    ~UniqueHandle() {
        close();
    }

    void close() {
        if (value != nullptr && value != INVALID_HANDLE_VALUE) {
            CloseHandle(value);
            value = nullptr;
        }
    }

    HANDLE value = nullptr;
};

class PseudoConsoleHandle {
public:
    PseudoConsoleHandle() = default;
    PseudoConsoleHandle(const PseudoConsoleHandle&) = delete;
    PseudoConsoleHandle& operator=(const PseudoConsoleHandle&) = delete;
    ~PseudoConsoleHandle() {
        close();
    }

    void close() {
        if (value != nullptr) {
            close_function(value);
            value = nullptr;
        }
    }

    PseudoConsole value = nullptr;
    ClosePseudoConsoleFunction close_function = nullptr;
};

class AttributeList {
public:
    AttributeList() = default;
    AttributeList(const AttributeList&) = delete;
    AttributeList& operator=(const AttributeList&) = delete;
    ~AttributeList() {
        if (value != nullptr) {
            DeleteProcThreadAttributeList(value);
        }
    }

    PPROC_THREAD_ATTRIBUTE_LIST value = nullptr;
};

int fail(std::string_view message) {
    std::cerr << message << '\n';
    return 1;
}

std::wstring quote(const std::filesystem::path& path) {
    return L"\"" + path.native() + L"\"";
}

std::string utf8(std::u8string_view value) {
    return {reinterpret_cast<const char*>(value.data()), value.size()};
}

template<typename Function>
Function load_function(HMODULE module, const char* name) {
    static_assert(std::is_pointer_v<Function>);
    static_assert(std::is_trivially_copyable_v<Function>);
    static_assert(sizeof(Function) == sizeof(FARPROC));
    const auto address = GetProcAddress(module, name);
    if (address == nullptr) {
        return nullptr;
    }
    Function function = nullptr;
    std::memcpy(&function, &address, sizeof(function));
    return function;
}

int run(
    const std::filesystem::path& executable,
    const std::filesystem::path& source,
    const std::filesystem::path& repository,
    const std::filesystem::path& password
) {
    const auto kernel = GetModuleHandleW(L"kernel32.dll");
    if (kernel == nullptr) {
        return fail("GetModuleHandleW failed");
    }
    const auto create_console = load_function<CreatePseudoConsoleFunction>(
        kernel,
        "CreatePseudoConsole"
    );
    const auto close_console = load_function<ClosePseudoConsoleFunction>(
        kernel,
        "ClosePseudoConsole"
    );
    if (create_console == nullptr || close_console == nullptr) {
        return fail("ConPTY is unavailable");
    }

    UniqueHandle input_read;
    UniqueHandle input_write;
    UniqueHandle output_read;
    UniqueHandle output_write;
    if (!CreatePipe(&input_read.value, &input_write.value, nullptr, 0)
        || !CreatePipe(&output_read.value, &output_write.value, nullptr, 0)) {
        return fail("CreatePipe failed");
    }

    PseudoConsoleHandle console;
    console.close_function = close_console;
    const auto created = create_console(
        COORD{240, 80},
        input_read.value,
        output_write.value,
        0,
        &console.value
    );
    if (FAILED(created)) {
        return fail("CreatePseudoConsole failed with HRESULT " + std::to_string(created));
    }

    SIZE_T attribute_bytes = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attribute_bytes);
    if (attribute_bytes == 0) {
        return fail("InitializeProcThreadAttributeList did not return a size");
    }
    std::vector<std::byte> attribute_storage(attribute_bytes);
    AttributeList attributes;
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags |= STARTF_USESTDHANDLES;
    attributes.value = reinterpret_cast<PPROC_THREAD_ATTRIBUTE_LIST>(attribute_storage.data());
    startup.lpAttributeList = attributes.value;
    if (!InitializeProcThreadAttributeList(attributes.value, 1, 0, &attribute_bytes)) {
        attributes.value = nullptr;
        return fail("InitializeProcThreadAttributeList failed");
    }
    if (!UpdateProcThreadAttribute(
            attributes.value,
            0,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
            console.value,
            sizeof(console.value),
            nullptr,
            nullptr
        )) {
        return fail("UpdateProcThreadAttribute failed");
    }

    auto command = quote(executable) + L" backup check " + quote(source)
        + L" --repo " + quote(repository) + L" --password-file " + quote(password)
        + L" --content --verify-repo";
    PROCESS_INFORMATION process_info{};
    const auto process_created = CreateProcessW(
        nullptr,
        command.data(),
        nullptr,
        nullptr,
        FALSE,
        EXTENDED_STARTUPINFO_PRESENT,
        nullptr,
        nullptr,
        &startup.StartupInfo,
        &process_info
    );
    if (!process_created) {
        return fail("CreateProcessW failed with Windows error " + std::to_string(GetLastError()));
    }
    UniqueHandle process{process_info.hProcess};
    UniqueHandle thread{process_info.hThread};
    input_read.close();
    output_write.close();

    std::string output;
    std::thread reader([&] {
        std::array<char, 4096> buffer{};
        while (true) {
            DWORD count = 0;
            const auto read = ReadFile(
                output_read.value,
                buffer.data(),
                static_cast<DWORD>(buffer.size()),
                &count,
                nullptr
            );
            if (!read || count == 0) {
                break;
            }
            output.append(buffer.data(), count);
        }
    });

    const auto waited = WaitForSingleObject(process.value, 60000);
    if (waited != WAIT_OBJECT_0) {
        TerminateProcess(process.value, 1);
    }
    DWORD exit_code = 1;
    const auto exit_code_read = GetExitCodeProcess(process.value, &exit_code);
    const auto exit_code_error = exit_code_read ? ERROR_SUCCESS : GetLastError();
    if (waited == WAIT_OBJECT_0) {
        Sleep(500);
    }
    console.close();
    reader.join();
    if (waited != WAIT_OBJECT_0) {
        return fail("cpcp did not exit within the ConPTY timeout");
    }
    if (!exit_code_read) {
        return fail("GetExitCodeProcess failed with Windows error " + std::to_string(exit_code_error));
    }
    if (exit_code != 0) {
        return fail("cpcp exited with code " + std::to_string(exit_code) + " inside ConPTY: " + output);
    }
    const auto expected = utf8(u8"文档/超对称粒子物理导论9787030812056.pdf");
    if (!output.contains(expected)) {
        return fail("ConPTY output did not preserve the UTF-8 path: " + output);
    }
    return 0;
}

}

int main(int argc, char** argv) {
    if (argc != 5) {
        return fail("usage: conpty_test <cpcp> <source> <repository> <password-file>");
    }
    try {
        return run(argv[1], argv[2], argv[3], argv[4]);
    } catch (const std::exception& error) {
        return fail(std::string("ConPTY test threw an exception: ") + error.what());
    }
}
