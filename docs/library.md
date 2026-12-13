# Using the library

There are two libraries with the same behaviour: C++17 (`silkroad::smc`) and .NET (`Silkroad.Smc`). Both have two parts:

- **The session** connects to the GlobalManager, logs in, sends the keep-alive and delivers answers. It is `Link` in C++ and
  `SmcSession` in .NET.
- **The plugin codecs** build a request and read an answer. They are plain functions and need no connection.

A retail server has not accepted every message yet: check [STATUS.md](STATUS.md).

## C++

Add this repository as a submodule and fetch its own submodule too:

```
git submodule add https://github.com/zilkra/silkroad-smc extern/silkroad-smc
git submodule update --init --recursive
```

```cmake
add_subdirectory(extern/silkroad-smc/cpp)
target_link_libraries(my_program PRIVATE silkroad::smc)
```

The console, the tests and the examples are not built then. If your project already has the target `silkroad::net`, that one
is used.

[cpp/examples/online_users.cpp](../cpp/examples/online_users.cpp) is a complete program: connect, log in, ask for the number
of players and print it. Every request follows the same four steps:

1. Build the request with the plugin's `Build...` function. An opcode of 0 means that the input was refused.
2. Register a handler for the answer's opcode with `Link::On`.
3. Send with `Link::Send`, or with `Link::SendToShard` for a request that a shard answers.
4. Call `Link::Pump` until the handler has run, and read the answer with the plugin's `Parse...` function.

For example, the launcher notices:

```cpp
#include "silkroad/smc/plugins/notice.h"

namespace notice = silkroad::smc::notice;

link.On(notice::kOpNoticeList, [&](const silkroad::net::Packet &packet) {
    notice::NoticeListResult result;
    std::string error;
    if (notice::ParseNoticeList(packet, result, error)) { /* result.articles */ }
});
link.Send(notice::BuildListNotices());
```

`Link` runs on one thread: the thread that calls `Pump` also runs the handlers. `Send` may be called from any thread.

## .NET

`Silkroad.Smc` targets netstandard2.1 and net8.0. It is not on NuGet yet, so add this repository as a submodule (as above) and
reference the project:

```
dotnet add reference extern/silkroad-smc/dotnet/src/Silkroad.Smc/Silkroad.Smc.csproj
```

[dotnet/examples/OnlineUsers](../dotnet/examples/OnlineUsers) is the same program as the C++ example. `SmcSession` reads in
the background, so a request is one call:

```csharp
using Silkroad.Net;
using Silkroad.Smc.Plugins.Notice;

Packet answer = await session.RequestAsync(NoticeCodec.BuildListNotices(), NoticeCodec.OpNoticeList);
if (NoticeCodec.TryParseNoticeList(answer, out NoticeListResult? notices, out string? error))
{
    // notices.Articles
}
```

| Call | Use it for |
|---|---|
| `RequestAsync` | A request that the GlobalManager answers |
| `RequestFromShardAsync` | A request that a shard answers. It takes a body id: `ShardEntry.ShardManagerId` |
| `GetArchitectureAsync` | The server processes and the shards, with their ids |
| `RequestMassiveAsync` | A long request that is sent in parts, such as a punishment |
| `On` | Messages that the server sends by itself |

`RequestAsync` waits 10 seconds by default (`SmcSessionOptions.RequestTimeout`).

## The game build

`Link::Options::target` (C++) and `SmcSessionOptions.Target` (.NET) name the game build of the server. The default is vSRO 1.188,
and it is the only one that works today: a login with iSRO-R returns `UnsupportedTarget` and sends nothing.

## Text and search

- **Text outside ASCII needs an encoding.** The game client reads text with the code page of the player's Windows. Pass that
  one, for example code page 1254 for Turkish players. In C++ pass the bytes. In .NET pass an `Encoding` or the bytes; without
  one, the call throws instead of guessing.
- **Refuse a `'` in search text.** The GlobalManager puts some search texts between quotes in a database command. The `smc`
  console refuses a quote, but the libraries do not. Check text that comes from somebody else.
- **Do not log raw shard records.** The architecture answer (`0xB002`) has fields for the database connection strings of every
  shard. Use `Architecture::Servers()` and `Shards()` in C++, or `Architecture.Servers` and `Shards` in .NET.
- **Never send a password you typed into a log.** The session needs it only for the login, and the protocol is not encrypted:
  see the safety notes in [usage.md](usage.md#safety).
