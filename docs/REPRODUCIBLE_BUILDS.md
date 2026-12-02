# Reproducible Builds and Release Artifacts

## 1. Official artifacts

The manually triggered `Release` workflow builds three targets from one existing tag:

| Target | Runner | vcpkg triplet | Archive |
| --- | --- | --- | --- |
| Linux x86-64 | `ubuntu-24.04` | `x64-linux` | `.tar.gz` |
| Windows x86-64 | `windows-2025` with MinGW | `x64-mingw-static` | `.zip` |
| macOS ARM64 | `macos-15-arm64` | `arm64-osx` | `.tar.gz` |

The tag must name the current `main` commit and match the project version. Each target runs the complete native Release test suite, builds `cpcp` again in a different directory with tests disabled, and requires byte-for-byte equality of the two executables. Publication is a separate job and runs only after every target succeeds.

Archives contain the executable, project and third-party licenses, security guidance, format and durability documents, the independent Python recoverer, and `build-info.json`. The release also contains a `SHA256SUMS` file. GitHub-generated source archives are not part of the deterministic packaging contract.

## 2. Reproduce the official check

Clone the repository and check out the release tag. Check out exactly the baseline recorded in `vcpkg.json`; do not use an arbitrary current vcpkg installation:

```bash
git clone https://github.com/gengyunmaster/cpcp.git
cd cpcp
git checkout v0.1.0
export VCPKG_ROOT=/path/to/vcpkg
git clone https://github.com/microsoft/vcpkg.git "$VCPKG_ROOT"
git -C "$VCPKG_ROOT" checkout "$(python3 -c 'import json; print(json.load(open("vcpkg.json"))["builtin-baseline"])')"
export SOURCE_DATE_EPOCH="$(git show -s --format=%ct HEAD)"
cmake --preset release
cmake --build --preset release
ctest --preset release
cmake --preset release -B build/reproducible -DBUILD_TESTING=OFF
cmake --build build/reproducible --target cpcp
cmake -E compare_files build/release/cpcp build/reproducible/cpcp
```

On Windows, use `cpcp.exe`, the `x64-mingw-static` triplet, and the workflow's MinGW environment. On macOS ARM64, use `arm64-osx`. The workflow installs the native build prerequisites before bootstrapping vcpkg.

Create the deterministic archive with `tools/package_release.py`. Its arguments are shown in `.github/workflows/release.yml`. It uses sorted entries, fixed permissions, the source commit time instead of the packaging time, deterministic gzip metadata, and normalized tar or ZIP ownership metadata.

## 3. Scope of the guarantee

The comparison demonstrates reproducibility under the same source, compiler, linker, runner image, environment, and locked dependency graph. It does not claim identical bytes across arbitrary compilers, operating-system versions, architectures, or future GitHub runner images. The workflow records those inputs in `build-info.json` so a reviewer can recreate the intended environment.

The vcpkg baseline pins port definitions and source hashes. The workflow pins GitHub actions by full commit and checks out the vcpkg baseline explicitly. `SOURCE_DATE_EPOCH` comes from the tagged commit. MinGW linking disables PE timestamp insertion. Release builds omit debug paths, and the second build uses a separate directory to detect accidental build-path dependence.

These measures do not replace a security audit, authenticated maintainer signatures, or verification of the compiler and runner supply chain. Users should verify the published checksum against the expected release and perform their own restoration tests before relying on the binaries.

Linux binaries use the Ubuntu 24.04 system ABI. macOS artifacts support ARM64, not Intel. Windows artifacts use the MinGW static dependency configuration. Platform support for repository durability remains subject to `docs/PLATFORM_DURABILITY.md`; successful execution does not prove power-loss durability on a particular device.
