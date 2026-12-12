# silkroad-smc

[![CI](https://github.com/zilkra/silkroad-smc/actions/workflows/build.yml/badge.svg)](https://github.com/zilkra/silkroad-smc/actions/workflows/build.yml)

The vSRO 1.188 Service Manager (SMC) protocol: a C++17 library, a command-line console and a .NET library.
It covers all 17 retail SMC plugins:

CAS, ConcurrentUserLog, IPBlock, ModulePatch, Notice, SR_Notice, SR_Scheduler, SR_Statistics,
SR_UserBlock, SR_UserData, SR_UserEdit, SR_UserLog, SR_UserPunishment, Security, ServerControl,
UserControl and UserStatistics.

silkroad-smc started as internal tooling at Zilkra and is now open source.

Every packet layout in this project is derived from the retail binaries and cited as
DLL + function or DLL + address (see CONTRIBUTING.md). The retail files are described by hash in
[docs/BINARIES.md](docs/BINARIES.md) and are not distributed here.

## What is where

| Folder | What it holds |
|---|---|
| `cpp/include/silkroad/smc/`, `cpp/src/` | The C++17 library: the console session and one codec per plugin |
| `cpp/app/` | `smc`, the command-line console |
| `cpp/tests/` | The C++ tests |
| `dotnet/` | The .NET library `Silkroad.Smc` and its tests |
| `vectors/` | Test cases that the C++ and the .NET tests both read |
| `docs/` | The command guide, the state of every operation and the protocol notes |
| `extern/silkroad-net` | The wire layer, a git submodule |

## Status

- A codec, tests and `smc` command-line verbs for 14 plugins. Three plugins have no wire messages, so they need
  no codec: IPBlock, UserStatistics and SR_UserBlock.
- The console has been run against a retail 1.188 test server. [docs/STATUS.md](docs/STATUS.md) has one row for
  every operation and says which ones a retail server accepted, which are read from the binaries only, and
  which are not confirmed. The notes for each plugin are in [docs/plugins](docs/plugins). A GUI is planned.
- The wire layer (framing, session security, TCP connector, multipart transfer) is the `silkroad-net` git
  submodule of this repository.

## Usage

Download `smc` for Windows or Linux from the releases page, or build it (below). Give it the GlobalManager
address, an SMC account, and the name of an environment variable that holds the password:

```
smc --gm 192.0.2.10:15779 --user operator --pass-env SMC_PASS session users
smc --gm 192.0.2.10:15779 --user operator --pass-env SMC_PASS sr-notice send 7 "Restart in 10 minutes" --yes
smc help
smc <plugin> help
```

Commands that change the server need `--yes`. Add `--json` for JSON output. The exit code is 0 on success,
1 when the server could not be reached or the command failed, and 2 for a wrong command line.
[docs/usage.md](docs/usage.md) lists every command and its arguments, the output format and the safety notes.
Never expose the GlobalManager port to the internet.

See [CHANGELOG.md](CHANGELOG.md) for what changed in each version.

## Platform

Windows and Linux are supported. The TCP connector uses Winsock on Windows and POSIX sockets on Linux.

## Build

Requires CMake 3.16 or newer and a C++17 compiler (Visual Studio 2019 or newer on Windows, GCC or Clang on Linux).

The wire layer is the `silkroad-net` git submodule at `extern/silkroad-net`, so clone with submodules:

```
git clone --recursive <url of this repository>
```

or, in an existing clone:

```
git submodule update --init
```

Windows:

```
cmake -S cpp -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

Linux:

```
cmake -S cpp -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

The console is built as `smc` (`smc.exe` on Windows). The wire layer's own tests are part of
silkroad-net and are not built here.

To use the library in your own CMake project, add this repository as a submodule with its own submodule:

```cmake
add_subdirectory(extern/silkroad-smc/cpp)
target_link_libraries(my_program PRIVATE silkroad::smc)
```

```cpp
#include "silkroad/smc/link.h"
#include "silkroad/smc/plugins/notice.h"
```

The console and the tests are not built then. Set `SILKROAD_SMC_BUILD_APP=ON` or `SILKROAD_SMC_BUILD_TESTS=ON` to build them.
If your project already has the target `silkroad::net`, that one is used.

## .NET library

`dotnet/` holds `Silkroad.Smc`, a .NET library (netstandard2.1 and net8.0) with the same protocol: the console
session and the messages of all 14 plugins that talk to the server. [dotnet/PORTING.md](dotnet/PORTING.md) describes how a
C++ codec is ported. The test vectors in
[vectors/](vectors/README.md), which both test suites read, keep the C++ and the .NET codecs in step. It builds on the
.NET wire layer of the same `silkroad-net` submodule.

The session and seven plugins (UserControl, SR_Notice, Notice, ConcurrentUserLog, SR_UserPunishment, SR_UserLog and
SR_UserData) have been run against a retail server (2026-12-12). The .NET code of SR_UserEdit, SR_Statistics, SR_Scheduler,
Security, ServerControl, CAS and ModulePatch has only been tested with the vectors so far. Text outside ASCII needs an encoding:
the game client reads text with the code page of the player's Windows, so pass that one (for example code page 1254 for
Turkish players) to the `string` overloads, or pass the bytes.

```
dotnet test dotnet/Silkroad.Smc.sln -c Release
```

## Licence

MIT, see [LICENSE](LICENSE).
