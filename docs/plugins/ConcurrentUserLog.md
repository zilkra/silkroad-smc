# ConcurrentUserLog.dll — message inventory

Source: `ConcurrentUserLog.dll` (Ghidra 12.1.2 export of the retail
`SMPlugins\ConcurrentUserLog.dll`). 

Framework facts used (same shared framework as the other SMC plugins, different addresses here):
a message keeps its opcode at `+0x1050`, the write cursor/limit at `+0x103e`/`+0x104c`, the read
cursor at `+0x103c` and the body at `+0x1034`; `(**(code **)(*netptr + 8))(opcode)` allocates,
`(**(code **)(*netptr + 0x10))(msg)` sends (`netptr` = `DAT_10081c90`, used at
ConcurrentUserLog.dll FUN_10005060); `FUN_10005060(ptr)` is the raw append memcpy (body at
ConcurrentUserLog.dll, width = `unaff_DI` of the call site, i.e. not visible in the export),
`FUN_10006090()` appends `[u16 length][bytes]` (body, it computes `lstrlenA`, appends the
`u16` length and the characters), `FUN_10014c10(dest,n)` is the read-side
counterpart (n bytes, body, memcpy).

## What the plugin is

ConcurrentUserLog is the **concurrent-user log viewer**: it asks the division manager for the
logged-in-user history of one shard (or all shards) over a period and draws it as rows/graph. The UI
strings in the DLL name the whole surface — the shard combo (`"All Shards"`), the period combo
(`"Per Hour"`, `"Per Day"`, `"Per Week"`, `"Per Month"`), the two date-time
pickers (`"Begin Time"`, `"End Time"`) and the result columns (`"Total"`,
`"UserCount"`). It is a pure read-only report tab: one request, one answer.

## Messages

The plugin's handler table is cleared at ConcurrentUserLog.dll (`_memset(param_1 + 0x1f, 0, 0x3fffc)`)
and dispatched (`handler = *(code**)(param_1 + 0x7c + opcode*4)`), so
`opcode = tableIndex - 0x1f`. Only one slot is ever filled:
`unaff_EBX[0xb431] = (int)FUN_100016d0`, i.e. **opcode `0xb412` -> `FUN_100016d0`**.

| Direction | Opcode | Name (descriptive) | Body layout (field: type, in order) | Function | Confidence |
|---|---|---|---|---|---|
| send | `0x7412` | get concurrent-user log | `shardId: u16` (0 = "All Shards"), `period: u8` (0 per hour, 1 per day, 2 per week, 3 per month), `beginTime: [u16 len]bytes`, `endTime: [u16 len]bytes` | `FUN_10001510` | HIGH. The first value is read from the control at `[this+0x4007c]` and appended with width 2 (`mov edi, 2`, `0x100015ed`); the second comes from `[this+0x40080]` as one byte and is appended with width 1 (`0x10001603`). The window init (`0x100012a0` to `0x10001444`) fills the first control with "All Shards" (data 0) and every shard of the console's list with the shard's u16 id, and the second with "Per Hour", "Per Day", "Per Week", "Per Month". The GlobalManager runs `_GetConcurrentUserLog <shard>, <period>, '<begin>', '<end>'` in that order. The strings are formatted `"%d-%d-%d %02d:%02d:%02d"` (no zero padding of month and day) |
| recv | `0xb412` | concurrent-user log result | `shardId: u16` (the request's shard id echoed, 0 = all shards), then ONE block: `{ u8 01, record[0x26] }* u8 00` | handler `FUN_100016d0` | HIGH. The function reads the header, then either the all-shards loop (header 0) or the single-shard loop (flag, record, flag); each path ends the function. There is no second block |
| - | - | the 38-byte record | `begin: 16 bytes` (i16 year, u16 month, u16 day, u16 hour, u16 minute, u16 second, u32 fraction), `end: 16 bytes` (same), `shardId: u16` (+0x20), `users: u32` (+0x22) | `FUN_10005ef0`, `FUN_100016d0` | HIGH. `FUN_10005ef0` formats `"%d-%02d-%02d %02d:%02d:%02d"` from the words at +0, +2, +4, +6, +8, +0xa; the single-shard path prints +0 as "Begin Time", +0x10 as "End Time" and the rest as "UserCount"; the all-shards path looks the shard up with the u16 at +0x20 and stores it with the u32 at +0x22 |

## Request -> answer pairing and result codes

| Request | Answer | Notes |
|---|---|---|
| `0x7412` | `0xb412` | one request / one answer; `0x7412 + 0x4000 = 0xb412` and `0xb412` is the only registered handler |

The handler checks **no result/error code at all**: it empties the list view, then reads the body straight into rows. A failure is an empty log.

## Live check on the retail test server (2026-12-11)

Label: accepted by retail server (our `0x7412` request, retail GlobalManager on the test server).

| Request | Answer | Finding |
|---|---|---|
| shard 0 (all), period 0, a full year | `0xb412`, 683283 bytes in 168 massive chunks | header 0, then 17520 rows of 38 bytes and the final 0 flag. Nothing follows the block |
| shard 1 / 3, period 1 / 2 / 3 | `0xb412` | the header echoes the shard id of the request. The first rows decode as 2026-01-01 00:00:00 to 01:00:00, shard 3, 0 users |

The earlier notes called the first request field the period and read the echoed header as the period; the machine code shows it is
the shard id, so a request typed as "period 1, shard 3" asked for shard 1, period 3.

## Open questions

1. The three-way meaning of the fraction word of the two timestamps (the console never shows it).
2. The shard list the console fills its combo from comes from its own server list, not from the wire.
