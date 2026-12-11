# silkroad-smc

[![CI](https://github.com/zilkra/silkroad-smc/actions/workflows/build.yml/badge.svg)](https://github.com/zilkra/silkroad-smc/actions/workflows/build.yml)

A C++17 library and command-line console for the vSRO 1.188 Service Manager (SMC) protocol,
covering all 17 retail SMC plugins:

CAS, ConcurrentUserLog, IPBlock, ModulePatch, Notice, SR_Notice, SR_Scheduler, SR_Statistics,
SR_UserBlock, SR_UserData, SR_UserEdit, SR_UserLog, SR_UserPunishment, Security, ServerControl,
UserControl and UserStatistics.

silkroad-smc started as internal tooling at Zilkra and is now open source.

Every packet layout in this project is derived from the retail binaries and cited as
DLL + function or DLL + address (see CONTRIBUTING.md). The retail files are described by hash in
[docs/BINARIES.md](docs/BINARIES.md) and are not distributed here.

## Status

- Network core: packet framing, session security, byte transport, a TCP connector and multipart transfer. This
  lives in `silkroad-net`, which is a git submodule of this repository.
- Console session (link, login, keepalive).
- A codec, tests and console verbs for 14 plugins: CAS, ConcurrentUserLog, ModulePatch, Notice,
  SR_Notice, SR_Scheduler, SR_Statistics, SR_UserData, SR_UserEdit, SR_UserLog, SR_UserPunishment,
  Security, ServerControl and UserControl.
- No wire messages, so no codec is needed (the notes record why):
  - IPBlock is the "Login IP" tab, filled from data the console already holds.
  - UserStatistics draws the user-count graph from data the console already holds.
  - SR_UserBlock ships as an empty DLL with no plugin in it.

The console has been run against a retail 1.188 test server. Each plugin's notes under
[docs/plugins](docs/plugins) say which messages the retail server accepted and which layouts are
still unconfirmed. A GUI is planned.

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
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

Linux:

```
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

The console is built as `smc` (`smc.exe` on Windows). The wire layer's own tests are part of
silkroad-net and are not built here.

## Licence

MIT, see [LICENSE](LICENSE).
