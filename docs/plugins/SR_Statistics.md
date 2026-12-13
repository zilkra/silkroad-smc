# SR_Statistics.dll: message inventory

Source: the retail `SMPlugins\SR_Statistics.dll`, read against the retail `SR_ShardManager.exe`.

Facts used here: the plugin builds its request in `FUN_10001c90` and reads the answer in `FUN_100040c0` (result and
error code) and `FUN_100021b0` (the per-kind records). Every append goes through `FUN_1000e810`, which copies the
number of bytes held in the `DI` register; the width of each value is read from that register at the call. Strings are
`[u16 len][bytes]` (`FUN_1000f850`). `FUN_1001e200(dest, n)` is the multi-part read of `n` bytes.

Every date string is made by one helper (`FUN_100142f0`) from a date picker and a time picker, written as
`"%d-%d-%d %02d:%02d:%02d"`: year, month and day are NOT zero padded, for example `2026-12-1 00:00:00`.

## What the plugin is

SR_Statistics is the **per-shard statistics browser**: a combo of thirteen report kinds, kind-specific input
controls, one query button, and a multi-column result list. The window class is `CStatisticsWindow`, the
permission it asks for is the literal `"Shard_Statistics"` (refusal text `"permission denied!!"`), the shard must be selected (`"please select target"`) and the three result/input controls are
`0x415`, `0x422`, `0x424` (also disabled/enabled per query). The report
kinds are a fixed list added to a combo/list in this order:

| kind (`u8`) | name (literal) | extra input the UI asks for |
|---|---|---|
| `1` | `GoldAmount` | — |
| `2` | `Level Distribution` | one number from edit box `0x435`, validated `1..127` (`"Distribution value is 1 ~ 127"`) |
| `3` | `Char LastLogout` | one date (control `0x427`, no time picker) |
| `4` | `Level Ranking(Top100)` | — |
| `5` | `GoldAmount by LevelBound` | — |
| `6` | `Guild` | — |
| `7` | `Char Gold Ranking(Top100)` | — |
| `8` | `Cash Item Ranking` | two dates (`0x427`/`0x428` then `0x429`/`0x42a`) |
| `9` | `Char Type Distribution` | — |
| `10` | `User Gold Ranking(Top100)` | — |
| `0xb` | `Current Trijob Rewards` | — |
| `0xd` | `Gold Increment by Trade` | one number from edit box `0x44a`, validated `10..60` (`"Time Resolution must be 10 ~ 60."`) plus two dates |
| `0x19` | `Training Camp Ranking` | — |

## Messages

The window registers two handlers: `0x8005` -> `FUN_100040c0` and `0xb203` -> `LAB_10004240`.

### Request: `0x7203` envelope, inner `0x4005` (`FUN_10001c90`)

`[u16 body id]` (the server record's `+0x226`), `[u16 0x4005]`, `[u8 kind]`, then the tail of the kind. The kind byte is
the only byte written for every kind; there is no second leading byte. The bytes after it are written from
constants for kinds 3, 4, 5, 7 and 10.

| Kind | Tail | Source of the tail |
|---|---|---|
| 1, 6, 9, 0xb, 0x19 (and every kind above 0xd) | none | no case in the switch |
| 2 | `u8 distribution` | edit box `0x435`, 1..127 ("Distribution value is 1 ~ 127"); the width of one level bucket. Retail refuses only the text "0"; a larger value is cut to a byte |
| 3 | `[str date]`, `u8 5` | date picker `0x427` with no time picker, so the text ends in ` 00:00:00`; the byte is the constant 5, the width of one level bucket |
| 4 | `u8 100` | the constant 100, the top count |
| 5 | `u8 5` | the constant 5, the width of one level bucket |
| 7 | `u8 100` | the constant 100, the top count |
| 8 | `[str begin][str end]` | pickers `0x427`/`0x428` and `0x429`/`0x42a`; no trailing byte |
| 10 | `u8 100` | the constant 100 (the shard reads it, the procedure ignores it) |
| 0xd | `u8 resolution`, `[str begin][str end]` | edit box `0x44a`, 10..60 ("Time Resolution must be 10 ~ 60."); same pickers as kind 8 |

The shard reads these bytes in `SR_ShardManager.exe` `FUN_00480a70`: kind 2 `_QueryStatics_LevelDistribution %d`,
kind 3 `_QueryStatics_CharLastLogout '%s',%d`, kind 4 `select top %d CharName16,CurLevel,MaxLevel,ExpOffset from _Char ...`,
kind 5 `_QueryStatics_GoldAmount_Level %d`, kind 7 `select top %d CharName16, RemainGold from _Char ...`,
kind 8 `_CASHITEM_STATISTIC '%s', '%s'`, kind 0xd `_SMC_GOLD_INCREMENT_BY_TRADE %d, '%s', '%s'`.
Before v0.7.1 this library sent the kind value as the last byte of kinds 3, 4, 5, 7 and 10, so kind 4 returned the
top 4 characters, kind 7 the top 7, and kind 3 level buckets of width 3 instead of 5. The last byte is no longer an
argument.

### Answer: `0x8005` (`FUN_100040c0`, `FUN_100021b0`)

`[u8 result]`. Result 2 is a failure and is followed by `[u8 error code]`; the console prints
`"query error : <text>"` and re-enables its controls. Any other result is success: `[u8 kind]`, then `[u8 more]` and,
while `more` is not zero, one record and the next `[u8 more]`. The records come in multi-part `0x600d` messages.

Error codes the console prints:

| Code | Text |
|---|---|
| 2 | unknown |
| 3 | invalid operation |
| 4 | cannot find target |
| 5, 7 | db query failed |
| 6 | cannot find character |
| 8 | invalid session id |
| 9 | invalid overlap id |
| 12 | invalid storage type |
| any other (0, 1, 10, 11, 13 and up) | invalid Error Code(code) |

What the shard sends (`SR_ShardManager.exe` `FUN_00481080`): code 4 when the query produced no rows (so kinds 6 and 25
answer 4 on a shard with no guilds or training camp rows), code 7 when running the query failed, code 10 when the kind
is not in its switch. The console text for code 4 ("cannot find target") therefore means "no rows" here.

### Record layouts

The shard writes every row as `[u8 1][row buffer]` and ends the list with `[u8 0]`. The row buffer has a fixed size per
kind (`FUN_00481080`, row callback `0x004813c0`). For kinds 2 and 4 that size is larger than what the retail console
reads (6 and 0x4a bytes), so the console reads the zero padding as the next `more` flag and shows only the first row.
This library uses the shard's size and shows every row.

| Kind | Name | Row size | Fields |
|---|---|---|---|
| 1 | GoldAmount | 0x10 | `i64 GoldAmount`, `i64 Avg(GoldAmount)` |
| 2 | Level Distribution | 0x0e | `u8 Begin`, `u8 End`, `u32 Count`, 8 zero bytes (the console reads only the first 6 bytes) |
| 3 | Char LastLogout | 0x2a | `timestamp16 Begin Time`, `timestamp16 End Time`, `u8 Begin Level`, `u8 End Level`, `u32 Logout Count`, `u32 Total Count` |
| 4 | Level Ranking(Top100) | 0x4b | `char[64] CharName`, `u8 CurLevel`, `u8 MaxLevel`, `i64 ExpOffset`, 1 zero byte (the console reads the first 0x4a bytes) |
| 5 | GoldAmount by LevelBound | 0x16 | `u8 Begin`, `u8 End`, `i64 GoldAmount`, `i64 GoldAverage`, `u32 CharCount` |
| 6 | Guild | 0x44 | `char[64] GuildName`, `u32 GuildMemberCount` |
| 7 | Char Gold Ranking(Top100) | 0x48 | `char[64] CharName`, `i64 GoldAmount` |
| 8 | Cash Item Ranking | 8 | `u32 ItemRefID`, `u32 Sold Amount` |
| 9 | Char Type Distribution | 8 | `u32 RefObjID` (rows with 0 are skipped by the console), `u32 Count` |
| 10 | User Gold Ranking(Top100) | 0x88 | `char[128] AccountID`, `i64 GoldAmount` |
| 0xb | Current Trijob Rewards | 9 | `u8 JobType` (0 none, 1 trader, 2 robber, 3 hunter), `i64 Reward` |
| 0xd | Gold Increment by Trade | 0x38 | `timestamp16 Begin Time`, `timestamp16 End Time`, `i64 Paid`, `i64 Income`, `i64 HunterProfit`; the console computes Increment = HunterProfit - Paid + Income |
| 0x19 | Training Camp Ranking | 0x45 | `u32 Ranking`, `char[64] Mentor Name`, `u8 Buff Rank` |

`timestamp16` is six `u16` (year, month, day, hour, minute, second) and a `u32` fraction, written by the console as
`"%d-%02d-%02d %02d:%02d:%02d"`. Before v0.7.1 kind 3 rows were read as two 16-byte text strings and printed as garbage.

The console adds the `Total` rows (kinds 2 and 6), the `TOTAL` row (kind 0xd) and the `Ranking`/`Num` counters itself;
they are not on the wire. Kind 8 and 9 names come from the console's item and object tables.

### Relay failure `0xb203` (`LAB_10004240`)

The handler rewinds the read cursor, calls `FUN_10003650` (which re-enables the controls) and never reads the body. Retail
shows nothing on a relay failure. `ParseRelayError` only decodes the body for the console-session notes.

## Live check on the retail test server (2026-12-11)

The shard that serves these requests (body id 7 on the test cluster) answers every kind with `0x8005`. Sent to the game
shard (body 3) the same request gets no answer: only the body that serves `SR_` requests answers.

| Kind | Result |
|---|---|
| 1, 5, 9, 10, 0xb | rows |
| 2, 3, 4, 7 | rows, but kinds 3, 4 and 7 were sent the kind value as the last byte (wrong), kind 3 rows were decoded as text, and kinds 2 and 4 were read with the console's row size so they showed one row; see above |
| 6, 25 | error 4: no rows |
| 8, 13 | error 7: the shard's query failed (`_SMC_GOLD_INCREMENT_BY_TRADE` is not in the shard database) |
| 12 | error 10: kind not known |

The raw bodies of kinds 2 and 4 were not stored, so the 15-byte and 0x4c-byte strides come from the shard's code
(`FUN_00481080`), not from a capture.
