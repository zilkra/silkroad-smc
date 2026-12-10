# silkroad-smc

A C++17 library and command-line console for the vSRO 1.188 Service Manager (SMC) protocol,
covering all 17 retail SMC plugins:

CAS, ConcurrentUserLog, IPBlock, ModulePatch, Notice, SR_Notice, SR_Scheduler, SR_Statistics,
SR_UserBlock, SR_UserData, SR_UserEdit, SR_UserLog, SR_UserPunishment, Security, ServerControl,
UserControl and UserStatistics.

Every packet layout in this project is derived from the retail binaries and cited as
DLL + function or DLL + address (see CONTRIBUTING.md). The retail files are described by hash in
[docs/BINARIES.md](docs/BINARIES.md) and are not distributed here.

## Status

Phase 0: project skeleton. The `smc` library target currently only reports its version. The
library arrives in phases, published in this order:

1. network core (packet framing, session security, byte transport, TCP connector)
2. console session (link, login, keepalive)
3. multipart transfer
4. one codec per plugin, each with its tests and protocol notes
5. the command-line console (`smc` framework, then per-plugin verbs)
6. a GUI plan

Nothing here has been verified against a live server yet.

## Platform

Windows is the primary platform. The TCP connector that arrives in phase 1 is Winsock only;
there is no POSIX implementation.

## Build

Requires CMake 3.16 or newer and a C++17 compiler (Visual Studio 2019 or newer on Windows).

```
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

## Licence

MIT, see [LICENSE](LICENSE).
