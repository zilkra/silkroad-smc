# ServerControl.dll — message inventory

Source: `ServerControl.dll` (Ghidra export of the retail `SMPlugins\ServerControl.dll`).
Code: `cpp/include/silkroad/smc/plugins/server_control.h` and `cpp/src/plugins/server_control.cpp` (the console half that was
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
  GM's chunk size (console-session.md d3), unconfirmed.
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
Every id on the wire in `0x7005` to `0x7012` is a **server node id**, the first u16 of a process record of the `0xB002` server list.
The GlobalManager does not repeat the console's guards: it only looks the node up. The `smc` verbs `launch`, `shutdown`, `kill`,
`start-service` and `stop-service` therefore ask for the server list first and refuse like the console (see CLI verbs).

## Messages

`send` = the plugin writes it; `recv` = opcode registered in the window's handler table. HIGH = the layout follows from
literal widths in the export; unconfirmed = the export does not fix it (reason in the last column).

| Dir | Opcode | Name | Body (in wire order) | Export lines | Code | Confidence |
|---|---|---|---|---|---|---|
| send | `0x7005` | faculty poll of one module | `nodeId: u16` | (`FUN_10011410` sweep) | `BuildFacultyPoll` | HIGH |
| send | `0x7006` | launch one server process | `nodeId: u16`; the GlobalManager forwards `0x6301 {program number}` to the node's MachineManager | `FUN_10007dd0` | `BuildLaunchRequest` | HIGH |
| send | `0x7007` | shut down one server process | `nodeId: u16`; the GlobalManager forwards `0x6302 {program number}` to the node's MachineManager | `FUN_10007f70` | `BuildShutdownRequest(forced=false)` | HIGH |
| send | `0x7308` | forced shutdown (60000 ms watchdog) | `nodeId: u16` (same site, stack flag of `FUN_10007f70`); the GlobalManager sends `0x631d` straight to the process, not through the MachineManager | | `BuildShutdownRequest(forced=true)` | HIGH. The console uses it only in "Shutdown All Server", for `SR_GameServer` nodes after a 4 s wait |
| send | `0x7008` | start / stop the service of a module | `operation: u8` (1 start, 2 stop), `nodeId: u16`; the GlobalManager forwards `0x6303 {operation}` to the node | `FUN_10008940` | `BuildServiceStartStop` | HIGH |
| send | `0x7009` | performance poll of one machine | `machineNodeId: u16` (raw 2-byte store) | | `BuildPerfPoll` | HIGH |
| send | `0x7010` | change shard data, rename | `shardId: u16`, `mode: u8 = 0`, `name: [u16 len][bytes]` (≤ 16 bytes else `"max shard name is 16 byte"`) | `FUN_10006a60` case 7 | `BuildShardNameChange` | HIGH |
| send | `0x7010` | change shard data, max user | `shardId: u16`, `mode: u8 = 1`, `value: u16` | `FUN_10006a60` case 8 (the third append is 2 bytes wide, `ServerControl.dll 0x10006fd9`) | `BuildShardMaxUser` | HIGH |
| send | `0x7011` | change shard service type | `shardId: u16`, `type: u8` (**0 operating, 1 examine, 2 hidden**) | menu ids 0x10 (Operating, literal 0), 0x11 (Examine, literal 1), 0x12 (Hidden, literal 2); the all-shards menu `FUN_10008840` is called with 0 and 1 for Operating and Examine. The menu greys out Examine when the shard's type is 1 and Hidden when it is 2 | `BuildServiceTypeChange` | HIGH |
| send | `0x7012` | ask for the shard service list | *(empty)*, sent once at plugin load | | `BuildShardServiceListRequest` | HIGH |
| send | `0x7202` | refresh the notice/article cache | *(empty)* | `FUN_100067b0` case 5 | `BuildRefreshArticle` | HIGH |
| send | `0x7205` | refresh the franchise (PC-bang) IP data | *(empty)* | case 7 | `BuildRefreshFranchiseIp` | HIGH |
| send (relayed) | `0x4014` | suspect-user command to one shard | `command: u32` (`&param_1` is a `uint`); when `command != 2`: `count: u32`, then `count × jid: u32` (`std::vector<int>`, stride `>> 2`). `2` = show, nothing follows | `FUN_10008f40`; relay / | `BuildSuspectUserRequest` | HIGH on widths and the `== 2` branch. The command values are settled: 0 register, 1 unregister, 2 show (the ShardManager runs its register / unregister branch for 0 and 1 and lists the users for 2; the answer handler prints "Register", "Unregister", "Show Registered"). The frame-size bound is unconfirmed. The GlobalManager puts `[u32 operator JID][string operator name]` in front of the body before it reaches the ShardManager |
| recv | `0x2005` | topology state push | `kinds: u8` (bit 0 = 1, bit 1 = 2); for bit 0: `skip: u8`, `marker: u8`, then while the marker is not 2 `moduleId: u16`, `state: u32`, `marker: u8`; for bit 1: `skip: u8`, `marker: u8`, then while the marker is not 2 `key: u32`, `value: u32`, `marker: u8`. The console's handler ignores the body (it only refreshes the window); the library keeps it raw | `FUN_10011640`; SMC.exe `FUN_00407b60` reads it | `ParseTopologyPush` (raw) | HIGH |
| recv | `0xB005` | faculty-poll answer | `result: u8`, `nodeId: u16` and, when `result == 1`, `roundTrip: u32` (milliseconds). Kept raw | `0x10011380` | `ParseFacultyAnswer` (raw) | HIGH |
| recv | `0xB006` | launch answer | `result: u8`; `1` then `nodeId: u16`; otherwise `reason: u8`, `nodeId: u16`. Reasons: 1 "invalid module id", 2 "invalid path : create process failed", 3 "relaymsg failed", 4 "invalid server id". Kept raw | `0x10011660` | `ParseLaunchAnswer` (raw) | HIGH |
| recv | `0xB007` | shutdown answer | `result: u8`; `1` then `nodeId: u16`; otherwise `reason: u8`, `nodeId: u16`. Reasons: 0 "invalid server id", 1 "invalid module id", 2 "cannot find process", 3 "relaymsg failed", 4 "invalid server id". Kept raw | `0x100117c0` | `ParseShutdownAnswer` (raw) | HIGH |
| recv | `0xB008` | start/stop-service answer | `result: u8` (1 = success), `reason: u8`, `operation: u8` (1 `START_SERVICE`, 2 `STOP_SERVICE`), `nodeId: u16`. A failure prints the reason from the table 0 "invalid server id", 1 "relaymsg failed", 2 "invalid server". The GlobalManager writes `{02, 02, op, id}` for an unknown node and `{02, 01, op, id}` when the relay fails | `FUN_10011a80` (`cmp byte [esp+7], 1` at `0x10011b24`) | `ParseServiceAnswer` | HIGH |
| recv | `0xB009` | performance answer | `result: u8`; `2` then `reason: u8`, `machineNodeId: u16` (1 "invalid machine manager", 2 "relaymsg", 3 "machine manager internal error"); otherwise `machineNodeId: u16` and 8 × `u32` (32 bytes, stored raw; their names are not known). Kept raw | `0x10011bf0` | `ParsePerfAnswer` (raw) | HIGH on widths; the counters are unnamed |
| recv | `0xB010` | change-shard-data answer | `result: u8` (2 = `"change shard data failed !!!!"`, nothing else read), `shardId: u16`, `mode: u8`; then — only when the console knows the shard — `mode == 0` → name `[u16 len][bytes]` (clamped to the bytes left) else `maxUser: u16` | `FUN_10011f60` | `ParseShardDataAnswer` | HIGH (a missing or short value parses with `has_value = false`: retail reads it only for a shard it knows) |
| recv | `0xB011` | change-service-type answer | `result: u8`; `2` = "change shard service type failed"; otherwise `shardId: u16`, `type: u8`. Kept raw | `0x100123f0` | `ParseServiceTypeAnswer` (raw) | HIGH |
| recv | `0xB012` | shard service list answer | `result: u8` (2 = `"query shard service type failed..."`); else `more: u8` and, while `more != 0`, `shardId: u16`, `serviceType: u8`, `more: u8` (the third read lands in the variable the `while` tests; there is **no** separate state byte) | `FUN_10012170` | `ParseShardServiceList` | HIGH |
| recv | `0xB202` | refresh-article answer | `nodeId: u16`, `result: u8` (1 = "article refreshed", else "article refresh failed"). The live `{04 00 01}` is node 4, refreshed | `0x10011e30` | `ParseArticleAnswer` | HIGH |
| recv | `0xB205` | refresh franchise-IP answer | `result: u8`; `1` → `count: u32` (`FUN_10012dd0` is the 4-byte helper); else nothing | `FUN_10011ee0` | `ParseFranchiseAnswer` | HIGH on widths; unconfirmed on what the count counts |
| recv | `0xB308` | forced-shutdown answer | same shape as `0xB007`, reasons table at `0x1005a37c`. Kept raw | `0x10011920` | `ParseForcedShutdownAnswer` (raw) | HIGH |
| recv | `0x8014` | suspect-user answer | `result: u32` (1 done, **2 failed** = `"Failed to Investigate suspect user!! [ %d ]%s Command[ %d ]"`), `shardId: u16`, `command: u32` (the request's command echoed: 0 register, 1 unregister, 2 show), `count: u32`, then — unless `result` is 2 — `count × jid: u32` (a short list keeps the whole u32s and sets `truncated`). The first u32 is the one tested against 2 (`cmp dword [esp+0x20], 2` at `0x100125c9`); the third picks the text "Register" / "Unregister" / "Show Registered" | `FUN_100124d0` | `ParseSuspectUserAnswer` | HIGH |

The rows marked "kept raw" keep the body verbatim and never reject a length; their layouts are the ones in the table. The verbs
for them print the bytes and a verdict from the first byte (1 done, 2 failed), which is how the console reads them.

## CLI verbs (`smc … server-control <verb>`)

Read: `faculty <node>`, `perf <machine-node>`, `shard-services`, `topology` (waits for the `0x2005` push),
`suspect-show <shard-body-id>`. Write (need `--yes`): `launch`, `shutdown`, `kill` (forced), `start-service`,
`stop-service`, `rename-shard <shard> <name>`, `set-max-user <shard> <n>`, `set-service-type <shard> <operating|examine|hidden>`
(the numbers 0, 1, 2 also work),
`refresh-article`, `refresh-franchise-ip`, `suspect-register <shard-body-id> <jid>...`,
`suspect-unregister <shard-body-id> <jid>...`. Server-provided text goes through `silkroad::smc::SafeText`; JSON escaping covers
bytes below 0x20 and 0x7f.

`launch`, `shutdown`, `kill`, `start-service` and `stop-service` do what the retail console does before it sends: they ask for the
server list (a fresh `0xB002`), find the node, and refuse with exit code 1 and nothing sent when the console would refuse. There is no
override. `launch`: the node must be offline (state 0 or 8), its certifier must be known and not offline, its machine must be listed and the
machine's MachineManager must be in state 5. `shutdown` and `kill`: the node must not be offline, its program must not be
`GlobalManager`, `Certification` or `MachineManager` ("illegal server module"), then the same certifier and MachineManager checks.
`start-service` and `stop-service`: the node must be in the list and up (state 4 or 5). The console filters further by the kind of
tree item it was started from (state 4 and the program `GatewayServer` for one kind); the meaning of those kinds is not decoded, so the
verbs refuse only what no kind accepts. The "control locked" refusal needs a command still pending from the same console, which a
one-shot `smc` run never has; `monitor` keeps one watchdog map across the commands typed to it.

`monitor` is the long-running console. It does on a clock what the plugin does while its window is open: the one `0x7012` at connect,
the faculty and performance sweeps on the 5000 ms plugin timer (`FUN_10011500`, `FUN_10011546`), the `0x7204` poll on the console's
1666 ms tick (it goes straight to the net engine, so it does not refresh the keep-alive idle clock) and the `0x2002` after 5000 ms of
quiet. The export does not say which timer drives which sweep; both run on the 5000 ms plugin timer. The unanswered-probe counter of a
node is reset by any `0xB005` from it; the console's own handler is not decompiled, so that reading is inferred from the counter
`FUN_10011500` raises per probe. Module states come from the `0xB002` list and the kind-1 entries of the `0x2005` push (module id,
state); a module the list does not know asks for a fresh list.

## Request → answer pairing

`0x7005→0xB005`, `0x7006→0xB006`, `0x7007→0xB007`, `0x7308→0xB308`, `0x7008→0xB008`, `0x7009→0xB009`, `0x7010→0xB010`,
`0x7011→0xB011`, `0x7012→0xB012`, `0x7202→0xB202`, `0x7205→0xB205`, `0x4014→0x8014` (the `+0x4000` rule for the relayed
pair), plus the unsolicited `0x2005`. Watchdogs the console arms before sending: launch / shutdown 10000 ms, forced
60000 ms, start/stop service 1000 ms, plugin timer 5000 ms.

## Open questions

1. The names of the eight `0xB009` performance counters, and the `0x4014` frame-size bound.
2. What the second and third `0x2005` kind-2 values (`[u32 key][u32 value]`) are.
3. The item kinds of the console's tree that decide the `start-service` / `stop-service` filter.
5. Not done: the all-shard `0x7011` sweep (`FUN_10008840`) filters shards by a console-side state call
   (`+0x80`, `!= 2`) that is not in the export, so no verb sends it; `set-service-type` covers the per-shard menu action.
6. Not a message: the alarm window flow lives in `CommonGuiControl.dll`.

## Live check on the retail test server (2026-12-11)

Label: accepted by retail server (answers carry the expected opcode and the node or shard id we sent).


* Reads: `topology`, `faculty`, `shard-services` and `perf` (machine node 3) answered. `perf` for a node that is not a machine answered
  with a failure byte. `suspect-show` for body 7 was reported as failed: that was the old reading of the answer, which tested the third u32 (the command echo) instead of the first (the result).
* `set-service-type` 3 -> 1 -> 0 changed `_ShardService` and was restored. `rename-shard` and `set-max-user` for shard 3 were
  accepted (answers `0xb010` mode 0 and mode 1). `refresh-article` answered `0xb202 {04, 00, 01}`, `refresh-franchise-ip`
  answered "refreshed, count 1". The `_Shard` table of the test account DB is empty, so these two change no row.
* `launch`, `shutdown`, `kill`, `start-service` and `stop-service` were sent only for node id 999, which does not exist. The
  server answered each with its own answer opcode (`0xb006`, `0xb007`, `0xb308`, `0xb008`) and a failure byte, echoing the node id
  as a little-endian u16 (`e7 03`). That settles the node id position and width. A real stop or start was not run: it would
  stop a retail test service and the answer for success was not needed to place the fields.
