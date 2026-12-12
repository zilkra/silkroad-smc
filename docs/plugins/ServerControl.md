# ServerControl.dll — message inventory

Source: `ServerControl.dll` (Ghidra export of the retail `SMPlugins\ServerControl.dll`).
Every line number below was read in that export. Code: `cpp/include/silkroad/smc/plugins/server_control.h` and `cpp/src/plugins/server_control.cpp` (the console half that was
verified first, and the rest of it, live in `silkroad::smc::server_control`; tests `cpp/tests/test_smc_server_control.cpp`
and `tests/cpp/test_w3k_small_binaries.cpp`).

Framework facts used here:

* `CreatePlugin` stores the plugin's `ISMNet` in `DAT_1005b474` and the console-side object in `DAT_1005b470`.
  Sends are `(**(code **)(*DAT_1005b474 + 8))(opcode)` … `(**(code **)(*DAT_1005b474 + 0x10))(msg)`. The second send entry
  `(*DAT_1005b474 + 0x14)(targetNodeId, msg)` is the relay: only `0x4014` uses it, so it travels inside the
  `0x7203 {u16 body id, u16 inner opcode, payload}` envelope. The envelope is not part of the body below.
* Append helper `FUN_10010830(ptr)` copies a register-held byte count, so a field's width is the C type at the call
  site (Win32: `int`/`uint`/`long` = 4, `ushort` = 2, byte = 1). `FUN_10010a00()` appends a `[u16 len][bytes]` string.
* **Read direction (the earlier note had it backwards).** Every read site is `if (*(int *)(msg + 0x1048) == 0) <backward
  helper> else <forward helper>` (e.g.). The forward helpers (`FUN_10012ac0` u8, `FUN_10012b80` u16,
  `FUN_10012dd0` u32) run when `+0x1048` is **non-zero**; the backward "pop from the end" helpers (`FUN_10012b10`,
  `FUN_10012be0`, `FUN_10012e20`) only when it is zero. The string reader `FUN_10013170` has only the non-zero branch.
  A received frame is read forward, so **wire order = read order**, and that agrees with the GlobalManager's writers.
  The helpers throw on a short body; `FUN_10013170` instead clamps the length
  to the bytes left.
* **No multi-part sends.** `0x600d` does not occur in the export; every request is one plain frame. Frame body capacity is not
  in this export (the allocator is the framework's): the 4090-byte figure used to bound the `0x4014` JID list is the retail
  GM's chunk size (console-session.md d3), CAPTURE_GATED.
* Handler table of the console window (`"ServerControlWindow"`, `FUN_10011140`): cleared with
  `_memset(unaff_ESI + 0x24c, 0, 0x3fffc)` and dispatched at `param_1 + 0x24c + opcode*4`, so
  **`opcode = (tableByteOffset - 0x24c) / 4`**. Registrations: `0x8260 → 0x2005`, `0x2c260 → 0xB005`,
  `0x2c264 → 0xB006`, `0x2c268 → 0xB007`, `0x2c26c → 0xB008`, `0x2c270 → 0xB009`, `0x2c28c → 0xB010`, `0x2c290 → 0xB011`,
  `0x2c294 → 0xB012`, `0x2ca54 → 0xB202`, `0x2ca60 → 0xB205`, `0x2ce6c → 0xB308`, `0x2029c → 0x8014`.

## What the plugin is

ServerControl is the **division console's server-architecture page**: the window `"ArchitectureView"` draws the division's
module tree and drives every process and service action (menu strings: `"Launch Server Process"`, `"Shutdown Server
Process"`, `"Start Service"`, `"Stop Service"`, `"Refresh Article"`, `"Refresh Franchise IP Data (PC bang)"`,
`"Register Suspected User"`, `"Unregister Suspected User"`, `"Show Suspected User"`). Client-side guards
(`"server is not offline"`, `"certifier is not online"`, `"control locked"`, `"max shard name is 16 byte"`) are in
`glob::PrepareLaunch` / `PrepareShutdown`. Everything goes to the division manager; only `0x4014` is relayed to a shard.

## Messages

`send` = the plugin writes it; `recv` = opcode registered in the window's handler table. HIGH = the layout follows from
literal widths in the export; CAPTURE_GATED = the export does not fix it (reason in the last column).

| Dir | Opcode | Name | Body (in wire order) | Export lines | Code | Confidence |
|---|---|---|---|---|---|---|
| send | `0x7005` | faculty poll of one module | `nodeId: u16` | (`FUN_10011410` sweep) | `BuildFacultyPoll` | HIGH |
| send | `0x7006` | launch one server process | `nodeId: u16` | (`FUN_10007dd0`) | `BuildLaunchRequest` | HIGH |
| send | `0x7007` | shut down one server process | `nodeId: u16` | (`FUN_10007f70`) | `BuildShutdownRequest(forced=false)` | HIGH |
| send | `0x7308` | force-shut-down (60000 ms watchdog) | `nodeId: u16` (same site) | | `BuildShutdownRequest(forced=true)` | HIGH |
| send | `0x7008` | start / stop the service of a module | `operation: u8` (1 start, 2 stop), `nodeId: u16` | `FUN_10008940` | `BuildServiceStartStop` | HIGH on layout and on 1/2 |
| send | `0x7009` | performance poll of one machine | `machineNodeId: u16` (raw 2-byte store) | | `BuildPerfPoll` | HIGH |
| send | `0x7010` | change shard data, rename | `shardId: u16`, `mode: u8 = 0`, `name: [u16 len][bytes]` (≤ 16 bytes else `"max shard name is 16 byte"`) | `FUN_10006a60` case 7 | `BuildShardNameChange` | HIGH |
| send | `0x7010` | change shard data, max user | `shardId: u16`, `mode: u8 = 1`, `value` (third append `auStack_30`) | `FUN_10006a60` case 8 | `BuildShardMaxUser` | HIGH on the first two fields; **CAPTURE_GATED** on the value width (u16 used: answer's `maxUser: u16` and the GM reader) |
| send | `0x7011` | change shard service type | `shardId: u16`, `type: u8` (0 operating, 1 hidden, 2 examine) | menu cases 0xf-0x11; all-shard sweep (type is a literal one-byte store) | `BuildServiceTypeChange` | HIGH |
| send | `0x7012` | ask for the shard service list | *(empty)*, sent once at plugin load | | `BuildShardServiceListRequest` | HIGH |
| send | `0x7202` | refresh the notice/article cache | *(empty)* | `FUN_100067b0` case 5 | `BuildRefreshArticle` | HIGH |
| send | `0x7205` | refresh the franchise (PC-bang) IP data | *(empty)* | case 7 | `BuildRefreshFranchiseIp` | HIGH |
| send (relayed) | `0x4014` | suspect-user command to one shard | `command: u32` (`&param_1` is a `uint`); when `command != 2`: `count: u32`, then `count × jid: u32` (`std::vector<int>`, stride `>> 2`). `2` = show, nothing follows | `FUN_10008f40`; relay / | `BuildSuspectUserRequest` | HIGH on widths and the `== 2` branch; **CAPTURE_GATED** on 0 = register / 1 = unregister (inferred from the answer strings and menu ids 0xd/0xe) and on the frame-size bound |
| recv | `0x2005` | topology state push | opaque: the handler passes the message to `FUN_10008dc0`, which this export does not decompile into a parser | `FUN_10011640` | `ParseTopologyPush` (raw) | CAPTURE_GATED |
| recv | `0xB005` | faculty-poll answer | opaque (`&LAB_10011380`) | | `ParseFacultyAnswer` (raw) | CAPTURE_GATED |
| recv | `0xB006` | launch answer | opaque (`&LAB_10011660`) | | `ParseLaunchAnswer` (raw) | CAPTURE_GATED |
| recv | `0xB007` | shutdown answer | opaque (`&LAB_100117c0`) | | `ParseShutdownAnswer` (raw) | CAPTURE_GATED |
| recv | `0xB008` | start/stop-service answer | `u8, u8, u8, u16` read in this order, then the module is looked up by the `u16` | `FUN_10011a80` | `ParseServiceAnswer` | HIGH on widths and order; **CAPTURE_GATED** on which byte is the success flag (the test reads a register) — the CLI shows the first, like the GM's `{r0,r1,op,node}` |
| recv | `0xB009` | performance answer | opaque (`&LAB_10011bf0`) | | `ParsePerfAnswer` (raw) | CAPTURE_GATED |
| recv | `0xB010` | change-shard-data answer | `result: u8` (2 = `"change shard data failed !!!!"`, nothing else read), `shardId: u16`, `mode: u8`; then — only when the console knows the shard — `mode == 0` → name `[u16 len][bytes]` (clamped to the bytes left) else `maxUser: u16` | `FUN_10011f60` | `ParseShardDataAnswer` | HIGH (a missing or short value parses with `has_value = false`: retail reads it only for a shard it knows) |
| recv | `0xB011` | change-service-type answer | opaque (`&LAB_100123f0`) | | `ParseServiceTypeAnswer` (raw) | CAPTURE_GATED |
| recv | `0xB012` | shard service list answer | `result: u8` (2 = `"query shard service type failed..."`); else `more: u8` and, while `more != 0`, `shardId: u16`, `serviceType: u8`, `more: u8` (the third read lands in the variable the `while` tests; there is **no** separate state byte) | `FUN_10012170` | `ParseShardServiceList` | HIGH |
| recv | `0xB202` | refresh-article answer | opaque (`&LAB_10011e30`) | | `ParseArticleAnswer` (raw) | CAPTURE_GATED |
| recv | `0xB205` | refresh franchise-IP answer | `result: u8`; `1` → `count: u32` (`FUN_10012dd0` is the 4-byte helper); else nothing | `FUN_10011ee0` | `ParseFranchiseAnswer` | HIGH on widths; CAPTURE_GATED on what the count counts |
| recv | `0xB308` | force-shutdown answer | opaque (`&LAB_10011920`) | | `ParseForcedShutdownAnswer` (raw) | CAPTURE_GATED |
| recv | `0x8014` | suspect-user answer | `u32`, `shardId: u16`, `u32` (`== 2` = `"Failed to Investigate suspect user!! [ %d ]%s Command[ %d ]"`), `u32 count` (held in `unaff_EBX`), then — unless the third `u32` is 2 — `count × jid: u32` (a short list keeps the whole u32s and sets `truncated`) | `FUN_100124d0` | `ParseSuspectUserAnswer` | HIGH on widths and order; **CAPTURE_GATED** on the role of the first `u32`, on `count` being the register-held fourth read, and on the Register/Unregister/Show naming (compares the same u16 that is the shard lookup key with 0/1/2 — possibly decompiler slot reuse) |

The opaque rows keep the body verbatim and never reject a length. The GlobalManager peer answers `0xB006/7/308/011` as
`{01...}` / `{02...}`; the verbs print the bytes and a `verdict` read from
that shape, which is the peer's, not the console's.

## CLI verbs (`smc … server-control <verb>`)

Read: `faculty <node>`, `perf <machine-node>`, `shard-services`, `topology` (waits for the `0x2005` push),
`suspect-show <shard-body-id>`. Write (need `--yes`): `launch`, `shutdown`, `kill` (forced), `start-service`,
`stop-service`, `rename-shard <shard> <name>`, `set-max-user <shard> <n>`, `set-service-type <shard> <0|1|2>`,
`refresh-article`, `refresh-franchise-ip`, `suspect-register <shard-body-id> <jid>...`,
`suspect-unregister <shard-body-id> <jid>...`. Server-provided text goes through `silkroad::smc::SafeText`; JSON escaping covers
bytes below 0x20 and 0x7f.

## Request → answer pairing

`0x7005→0xB005`, `0x7006→0xB006`, `0x7007→0xB007`, `0x7308→0xB308`, `0x7008→0xB008`, `0x7009→0xB009`, `0x7010→0xB010`,
`0x7011→0xB011`, `0x7012→0xB012`, `0x7202→0xB202`, `0x7205→0xB205`, `0x4014→0x8014` (the `+0x4000` rule for the relayed
pair), plus the unsolicited `0x2005`. Watchdogs the console arms before sending: launch / shutdown 10000 ms, forced
60000 ms, start/stop service 1000 ms, plugin timer 5000 ms.

## Open questions

1. `0x7008` stop value: the export writes `2` for stop; the stale GM-side `0` notes were corrected.
2. Seven handlers are undecompiled `LAB_` labels (`0xB005 0xB006 0xB007 0xB009 0xB011 0xB202 0xB308`) and `0x2005` is handed
   to a function the export shows no parser for: their bodies are kept raw.
3. `0xB008` success flag and `0x8014` first `u32` / count / command naming (see the table).
4. `0x7010` mode-1 value width and the `0x4014` frame-size bound.
5. Not done: the all-shard `0x7011` sweep (`FUN_10008840`) filters shards by a console-side state call
   (`+0x80`, `!= 2`) that is not in the export, so no verb sends it; `set-service-type` covers the per-shard menu action.
6. Not a message: the alarm window flow lives in `CommonGuiControl.dll`.

## Live check on the retail test server (2026-12-11)

Label: accepted by retail server (answers carry the expected opcode and the node or shard id we sent).


* Reads: `topology`, `faculty`, `shard-services` and `perf` (machine node 3) answered. `perf` and `suspect-show` for body 7
  answered with a failure byte, which is the server's answer for a node that is not a machine and for a user that does not exist.
* `set-service-type` 3 -> 1 -> 0 changed `_ShardService` and was restored. `rename-shard` and `set-max-user` for shard 3 were
  accepted (answers `0xb010` mode 0 and mode 1). `refresh-article` answered `0xb202 {04, 00, 01}`, `refresh-franchise-ip`
  answered "refreshed, count 1". The `_Shard` table of the test account DB is empty, so these two change no row.
* `launch`, `shutdown`, `kill`, `start-service` and `stop-service` were sent only for node id 999, which does not exist. The
  server answered each with its own answer opcode (`0xb006`, `0xb007`, `0xb308`, `0xb008`) and a failure byte, echoing the node id
  as a little-endian u16 (`e7 03`). That settles the node id position and width. A real stop or start was not run: it would
  stop a retail test service and the answer for success was not needed to place the fields.
