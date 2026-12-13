# silkroad-smc

[![CI](https://github.com/zilkra/silkroad-smc/actions/workflows/build.yml/badge.svg)](https://github.com/zilkra/silkroad-smc/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/zilkra/silkroad-smc)](https://github.com/zilkra/silkroad-smc/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Manage a vSRO 1.188 server without the retail Service Manager (SMC) window. silkroad-smc speaks the same protocol as
`SMC.exe` and its plugins, and comes as:

- **`smc`**, a command-line console for Windows and Linux, for scripts and scheduled tasks;
- **a C++17 library**, `silkroad::smc`;
- **a .NET library**, `Silkroad.Smc` (netstandard2.1 and net8.0).

## Try it

Download `smc` from the [latest release](https://github.com/zilkra/silkroad-smc/releases/latest). It needs the address of your
GlobalManager (port 15880 by default), an SMC account, and the name of an environment variable that holds the password.

Linux:

```
read -rs SMC_PASS && export SMC_PASS
./smc --gm 127.0.0.1:15880 --user operator --pass-env SMC_PASS session users
```

Windows (PowerShell):

```
$env:SMC_PASS = "your password"
.\smc.exe --gm 127.0.0.1:15880 --user operator --pass-env SMC_PASS session users
```

| Command | What it does |
|---|---|
| `session ping` | Checks the address, the account and the password |
| `session users` | Players online, in total and per shard |
| `user-control query "*"` | Lists every logged-in user |
| `notice add 0 "Maintenance" "Back at 18:00" --yes` | Adds a notice to the launcher |
| `session servers` | Lists the server processes and the body id of each shard |
| `sr-notice send <shard-body-id> "Restart in 10 minutes" --yes` | Shows a notice in the game |

Commands that change the server need `--yes`. Add `--json` for output that a script can read.
[docs/usage.md](docs/usage.md) has every command.

> [!WARNING]
> Never open the GlobalManager port to the internet. The protocol is not encrypted, and anyone who can read the traffic can log
> in. From outside, use an SSH tunnel or a VPN.

## Features

✅ accepted by a retail 1.188 test server · 🔧 accepted by a retail server, then corrected in v0.7.1, **not re-run yet** · 🧪 implemented and
tested here, but **not confirmed by a retail server yet**

**Server**
- ✅ Players online, in total and per shard
- ✅ Status of every server process and machine performance
- ✅ Rename a shard, set its maximum players, set it to operating
- 🔧 Set a shard to hidden or examine (the two values were swapped before v0.7.1)
- ✅ Reload the franchise IP list
- 🔧 Reload the launcher notices
- 🧪 List the server processes with their ids, ports and states
- 🧪 Launch, shut down or kill a server process, start or stop its service, with the retail console's safety checks
- 🧪 List the version of every module (uploading a patch is not supported yet)

**Notices**
- ✅ List, add, edit and delete launcher notices
- ✅ Send a notice into the game

**Players and accounts**
- 🔧 List and search the logged-in users (the row fields were misnamed before v0.7.1)
- ✅ Register, update or lift a punishment such as a ban
- 🔧 Search accounts (🧪 list the blocked and the expired users)
- ✅ Look up a character by name or nickname
- 🔧 Character details
- 🧪 Kick a logged-in user
- 🧪 Delete or rename a character, change a guild nickname, find items (stat and item edits are in the library only)
- 🧪 Register suspected users (listing them is 🔧)

**Logs and reports**
- ✅ Game log, server event log, siege log and SMC action log
- 🔧 History of the player counts (shard and period were swapped before v0.7.1)
- ✅ 3 reports (gold amount, character types, job rewards)
- 🔧 6 reports, for example level distribution and gold rankings (🧪 4 more)
- 🧪 Cash log and item history

**Game masters and SMC accounts**
- 🔧 Receive calls from players
- 🧪 Answer, search and process the calls
- 🧪 Manage SMC accounts and their permissions
- 🧪 Read the event schedule of a shard and its log, delete a schedule

**For programs**
- JSON output, clear exit codes, and `--yes` as a guard on every command that changes the server
- The same messages in C++ and in .NET, kept equal by shared test cases

Try a 🧪 command on a test server first, above all one that edits or deletes. [docs/STATUS.md](docs/STATUS.md) has one row for every
operation. In .NET, the messages of SR_UserEdit, SR_Statistics, SR_Scheduler, Security, ServerControl, CAS and ModulePatch have
not run against a server at all: the marks above come from `smc`.

All 14 retail plugins that talk to the server are covered. The other three, IPBlock, UserStatistics and SR_UserBlock, send
nothing.

## Roadmap

Until 1.0, a new version comes out only for the steps below or for a serious bug. Other changes wait on `main`.

- **0.8.0: tested on a real server.** Run the 🧪 operations against a retail server and fix what is wrong. This is the last planned
  version with breaking changes to the libraries.
- **1.0.0: stable.** No breaking change without a 2.0. The .NET library comes to NuGet. An operation that could not be confirmed
  stays marked as experimental and is not covered by this promise.
- **After 1.0:** support for iSRO-R, with its own test cases and status page. A desktop app is planned too, with its own versions.

## Use it in your program

```csharp
using Silkroad.Smc;

using SmcSession session = await SmcSession.ConnectAsync("127.0.0.1", 15880);
if (await session.LoginAsync("operator", password) == LoginError.None)
{
    UserPoll poll = await session.PollUsersAsync();
    foreach (UserPollShard shard in poll.Shards)
        Console.WriteLine($"shard {shard.Id}: {shard.Users} online");
}
```

[docs/library.md](docs/library.md) shows how to add the C++ or the .NET library to a project and how to send any request. The
same program in both languages is in [cpp/examples](cpp/examples) and [dotnet/examples](dotnet/examples).

## Build it

You need CMake 3.16 and a C++17 compiler (Visual Studio 2019 or newer, GCC or Clang), and the .NET 8 SDK for the .NET library.

```
git clone --recursive https://github.com/zilkra/silkroad-smc
cd silkroad-smc
cmake -S cpp -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
dotnet test dotnet/Silkroad.Smc.sln -c Release
```

If `extern/silkroad-net` is empty, run `git submodule update --init`.

| Folder | What it holds |
|---|---|
| `cpp/` | The C++ library, the `smc` console, examples and tests |
| `dotnet/` | The .NET library, an example and tests |
| `vectors/` | Test cases that the C++ and the .NET tests both read, so the two stay the same |
| `docs/` | [The documentation](docs/README.md) |
| `extern/silkroad-net` | [silkroad-net](https://github.com/zilkra/silkroad-net), the wire layer, as a submodule |

## Where the protocol comes from

Every message layout is read from the retail programs and cited as a DLL and a function. The exact files are listed by hash in
[docs/BINARIES.md](docs/BINARIES.md); they are not distributed here. silkroad-smc started as internal tooling at Zilkra.

Corrections are welcome, above all a result from a real server: see [CONTRIBUTING.md](CONTRIBUTING.md). Report a security problem
[privately](SECURITY.md).

## License

[MIT](LICENSE)
