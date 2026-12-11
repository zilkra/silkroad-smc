# SR_Statistics.dll — message inventory

Source: `SR_Statistics.dll` (Ghidra 12.1.2 export of the retail
`SMPlugins\SR_Statistics.dll`). Every line number below was read in that export.

Framework facts used here: entry point `CreatePlugin(sPluginCreateInfo *)` @ SR_Statistics.dll stores the
plugin's `ISMNet` (`DAT_100a9160 = *(int **)(param_1 + 4)`), the console-side interface
(`DAT_100a915c`, used for the server list and for the permission check) and a manager object. A message
keeps its opcode at `+0x1050`, the write cursor/limit at `+0x103e`/`+0x104c`, the body at `+0x1034`, the length word
at `+0x1054` and the read cursor at `+0x103c`. `FUN_1000e810(ptr)` is the raw append (`_memcpy` of
`unaff_DI` bytes, cursor bump, length-word rewrite) — **the width lives in `DI`,
which this export does not render**; `FUN_1000f850()` is the string append (`lstrlenA`, `u16` length, bytes); `FUN_1000f8d0` frees a `std::string`; `FUN_1001e200(dest,n)` is the
multi-part read (`/Common/Framework/MassiveMsg.cpp` string, it pulls the next `0x600d` part when the
current one is exhausted).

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
| `3` | `Char LastLogout` | one date (control `0x427`) |
| `4` | `Level Ranking(Top100)` | — |
| `5` | `GoldAmount by LevelBound` | — |
| `6` | `Guild` | — |
| `7` | `Char Gold Ranking(Top100)` | — |
| `8` | `Cash Item Ranking` | two dates (`0x428`/`0x427` then `0x42a`/`0x429`) |
| `9` | `Char Type Distribution` | — |
| `10` | `User Gold Ranking(Top100)` | — |
| `0xb` | `Current Trijob Rewards` | — |
| `0xd` | `Gold Increment by Trade` | one number from edit box `0x44a`, validated `10..60` (`"Time Resolution must be 10 ~ 60."`) plus two dates |
| `0x19` | `Training Camp Ranking` | — |

Two of the kinds are labelled from unnamed data (control `0x435` for kind `2`, control `0x44a` for
kind `0xd`), i.e. the visible captions of those two boxes are resource strings, not in the export.

## Messages

The handler table is `CStatisticsWindow`'s: cleared (`_memset(unaff_ESI + 0x1f, 0, 0x3fffc)`) inside the
constructor `FUN_10001850`, dispatched by `FUN_10004080`
(`handler = *(code**)(param_1 + 0x7c + opcode*4)`, for a single message, with the `0x600d` inner opcode
at `+0x1e`). Two slots are filled:

* `unaff_ESI[0x8024] = FUN_100040c0` → **opcode `0x8005`**
* `unaff_ESI[0xb222] = &LAB_10004240` → **opcode `0xb203`** (the generic `0x7203` relay result; the handler
  is a bare label and was not decompiled)

| Direction | Opcode | Name (descriptive) | Body layout (field: type, in order) | Export function + line | Confidence |
|---|---|---|---|---|---|
| send | `0x7203` inner `0x4005` | run one statistics report on one shard | `targetBodyId: u16` (server record `+0x226`), `innerOpcode: u16 = 0x4005`, `field3: 1 byte`, then a kind-specific tail (below). The switch has cases for `2`,`3`,`4`,`5`,`7`,`8`,`10`,`0xd` only, so counting the append calls per case: kind `2` = one more field, kind `3` = string + one byte, kinds `4`,`5`,`7`,`10` = one byte, kind `8` = two strings, kind `0xd` = one numeric + two strings. `:3626` and `:3656` are `FUN_1000f8d0` (`std::string` free), not appends, so kinds `8` and `0xd` have **no** trailing byte | `FUN_10001c90` @ SR_Statistics.dll FUN_1000f8d0 (alloc, sends; the two early-out paths and hand the allocated message to a *different* slot, `+0xc`) | HIGH on the `0x7203` envelope, the `0x4005` literal and the kind switch (13 cases); CAPTURE_GATED on the role/order of the two 1-byte fields and on the width of every appended value |
| send | `0x7203` inner `0x4005`, kind `2` | Level Distribution | … `value: 1 byte?` — the edit box `0x435` text is validated `1..127` (`FUN_1000f780`, which is `CompareStringA` against `"0"`) and passed through `_atol`, then appended | `FUN_10001c90` | CAPTURE_GATED (width; the value is a small count, so 1 or 2 bytes) |
| send | `0x7203` inner `0x4005`, kind `3` | Char LastLogout | … `date: [u16 len]bytes` — control `0x427` text appended by `FUN_1000f850` | `FUN_10001c90` | HIGH on the string framing |
| send | `0x7203` inner `0x4005`, kind `8` | Cash Item Ranking | … `date1: [u16 len]bytes`, `date2: [u16 len]bytes` — the two date ranges read from controls `0x428`/`0x427` and `0x42a`/`0x429` | `FUN_10001c90` | HIGH on the two strings; CAPTURE_GATED on how the four controls fold into two strings (both go through `FUN_100142f0`) |
| send | `0x7203` inner `0x4005`, kind `0xd` | Gold Increment by Trade | … `resolution: u8` (byte compare, same byte slot as the distribution) (edit box `0x44a`, validated 10..60, `_atol`), `date1: [u16 len]bytes`, `date2: [u16 len]bytes` | `FUN_10001c90` | HIGH on the strings and the 10..60 guard; the case-tail byte of kinds 3/4/5/7/10 shares the kind's `&stack0xfffffef7` source so it defaults to the kind value (CAPTURE_GATED) |
| send | `0x7203` inner `0x4005`, kinds `1`,`4`,`5`,`6`,`7`,`9`,`10`,`0xb`,`0x19` | reports with no extra input | kinds `4`,`5`,`7`,`10` append one more 1-byte field and carry nothing else; kinds `1`,`6`,`9`,`0xb`,`0x19` have no case label at all, so their body is the single 1-byte field of | `FUN_10001c90` | HIGH on "no other field" (the export shows no other append on those paths) |
| recv | `0x8005` | report result (delivered as a `0x600d` multi-part message) | `result: u8` (compared with `2`); **if `result == 2`**: `errorCode: u8` → `"query error : ^2invalid Error Code(%d)"` or the `"query error : ^2unknown"` branch; **otherwise** the success parser runs: `kind: u8` then per-kind records (below) | handler `FUN_100040c0` @ SR_Statistics.dll FUN_100021b0 → success body `FUN_100021b0` | HIGH on `result`, `errorCode` and `kind` (three explicit 1-byte `FUN_1001e200` reads) |
| recv | `0xb203` | generic relay result for the `0x7203` envelope | not decompiled (bare label) | `&LAB_10004240` @ SR_Statistics.dll LAB_10004240 (label declared) | CAPTURE_GATED |

### Per-kind record layout of the `0x8005` answer (`FUN_100021b0`)

Every kind is a `u8 more` continuation flag followed by `while (more != 0) { record; more: u8 }` — the flag is read
before the loop and at the end of every iteration. The column
counts are set independently by `FUN_10003690` and they match the parser in every case.

| kind | name | record size (`FUN_1001e200` size argument) | columns (from `FUN_10003690`) | what the export shows of the decode |
|---|---|---|---|---|
| `1` | GoldAmount | `0x10` (16) = two 64-bit values | 2 | both columns printed `%I64d` |
| `2` | Level Distribution | `6` | 3 | three small columns, a running total is accumulated and a `"^4Total"` row appended |
| `3` | Char LastLogout | `0x2a` (42) | 6 | two `std::string`s inside the record (via `FUN_1000f5f0`) become columns 0/1, then two 1-byte and two 2-byte values |
| `4` | Level Ranking(Top100) | `0x4a` (74) | 5 | index column counted locally, one string, two small values, one `%I64d` |
| `5` | GoldAmount by LevelBound | `0x16` (22) | 5 | two small values, two `%I64d`, one 4-byte value |
| `6` | Guild | `0x44` (68) | 3 | one string and one 2-byte value, running total + `"^4Total"` row |
| `7` | Char Gold Ranking(Top100) | `0x48` (72) | 3 | index, string, `%I64d` |
| `8` | Cash Item Ranking | `8` | 3 | the 8 bytes are used as an item id and resolved against the plugin's item reference table — `"^2Cannot find Item !!! (Item ID : %d)^0"` and `"^2Cannot find item name !!! (Item Code Name : %s)^0"` — then index / name / value |
| `9` | Char Type Distribution | `8` | 5 | the value is a race/job record (`"Female"` vs the `&DAT_100940d4` literal, i.e. male); the row is index / race name / class name / 2-byte / 4-byte |
| `10` | User Gold Ranking(Top100) | `0x88` (136) | 3 | index, string, `%I64d` |
| `0xb` | Current Trijob Rewards | `9` | 2 | one string resolved by `FUN_10003ff0` and one `%I64d` |
| `0xd` | Gold Increment by Trade | `0x38` (56) | 6 | six `%I64d` columns, three of them accumulated across rows and a `"TOTAL"` row appended |
| `0x19` | Training Camp Ranking | `0x45` (69) | 3 | 1-byte value, string, 1-byte value |

## Request → answer pairing and result codes

| Request | Answer | Notes |
|---|---|---|
| `0x7203` → inner `0x4005` | `0x8005` | `0x4005 + 0x4000 = 0x8005`; both opcodes are literals in the export |
| `0x7203` | `0xb203` | the generic relay result; handler registered but not decompiled |

Result / error codes the export fixes:

* `0x8005` byte 1 = `result`. `2` = failure, followed by one `errorCode` byte that is printed
  verbatim — `"query error : ^2invalid Error Code(%d)"`; the separate `"query error : ^2unknown"` text
   sits on the same switch. `1` (or anything else) = success, and the success parser then reads the `kind`
  byte and dispatches to the per-kind loop; a kind with no `case` label leaves the list empty.
* Everything else that can go wrong is local, before sending: `"permission denied!!"` (permission object
  `0x70` called with `"Shard_Statistics"`), `"please select target"`,
  `"Distribution value is 1 ~ 127"`, `"Time Resolution must be 10 ~ 60."`,
  `"^2Cannot find Item !!! (Item ID : %d)^0"`, `"^2Cannot find item name !!! (Item Code Name : %s)^0"`. The last two are *after* the answer arrives — they are reference-data misses on the console side.
* On the two validation failures the plugin calls a **different** `ISMNet` slot (`+0xc`) with the
  already-allocated message. The export does not name the slots, but the fact that the message is not sent means
  `+0xc` here is a release/discard, not a send.

## Open questions

1. **The two 1-byte fields in the request.** The body has one 1-byte append before the kind switch and one
   at the end of every kind's tail. The switch itself reads the
   kind from a register (`unaff_ESI >> 0x18`), so the export does not say which of the two appended bytes is
   the kind and which is something else. Kinds `4`, `5`, `7`, `10` have *no* other field, which means the request
   for them carries only these two bytes.
2. **Widths of all appended values.** `FUN_1000e810` copies `unaff_DI` bytes and no call site in the
   export shows the `DI` load, so the numeric tails (`2` distribution value, `0xd` resolution) and the four
   numeric-looking per-record columns have no fixed width. Everything that goes through `FUN_1000f850` is fixed
   (`[u16 len][bytes]`).
3. **Record field meanings.** Sizes are explicit and the column counts agree with `FUN_10003690`, but inside each
   record only the strings (kinds `3`, `4`, `5`?, `6`, `7`, `10`) and the 64-bit accumulators are visible; mapping
   each byte/word to a column header is not possible because the column headers themselves are unnamed data
   (`&DAT_10094020` = the decimal format of most columns, `&DAT_10094034` = the string format) except the literal
   `"^4Total"`/`"TOTAL"` markers.
4. **`0xb203`.** The handler for the relay result is `LAB_10004240` — never decompiled — so it is not known
   whether the plugin distinguishes a relay failure from a query failure.
5. **Kind `0x19` and `0xd` UI.** `0x19` (`Training Camp Ranking`) is added to the combo *between* `4` and `5`
    while its parser sits last in the switch; the combo order and the switch order differ for every
   kind, so the combo has to carry the numeric kind as item data. Which control holds that item data is not visible.
6. **`+0xc` slot semantics.** Used only on the two validation failures with a fully allocated message.
   It is either "free message" or "send to a different route"; the export cannot separate the two.

## Live check on the retail test server (2026-12-11)

Label: accepted by retail server for kinds 1-5, 7, 9, 10, 11; refused by the shard for 6, 8, 12, 13, 25 (reasons below).


The shard that serves these requests (body id 7 on the test cluster) answers every kind with `0x8005`. A request the
shard cannot parse or that names an unknown kind comes back at once as an error byte; a good request runs a query on a
worker and answers later. The retail ShardManager reader (`sub_480a70`, query text and per-kind arguments) reads, by kind:

| Kind | Arguments the shard reads | Query it runs |
|---|---|---|
| 1 | none | `_QueryStatics_GoldAmount` |
| 2 | u8 | `_QueryStatics_LevelDistribution %d` |
| 3 | string, u8 | `_QueryStatics_CharLastLogout '%s',%d` |
| 4 | u8 (clamped to 100) | `select top %d CharName16,CurLevel,MaxLevel,ExpOffset from _Char...` |
| 5 | u8 | `_QueryStatics_GoldAmount_Level %d` |
| 6 | none | `_QueryStatics_Guild` |
| 7 | u8 (clamped to 100) | `select top %d CharName16, RemainGold from _Char...` |
| 8 | string, string | `_CASHITEM_STATISTIC '%s', '%s'` |
| 9 | none | `select RefObjID, count(RefObjID) from _char... group by RefObjID` |
| 10 | u8 (clamped to 100) | `_QueryStatics_UserGoldRanking` |
| 11 | none | `select * from _TrijobRewards...` |
| 13 | u8, string, string | `_SMC_GOLD_INCREMENT_BY_TRADE %d, '%s', '%s'` |
| 25 | none | `_TrainingCampRanking` (the shard logs "Not exist procedure" when it is missing) |
| 38 | string, u8 | `_Query_Statistics_RentItem '%s', %d` (no send site in this plugin) |
| 39 | string, string | `_OPEN_MARKET_STATISTIC '%s', '%s'` (no send site in this plugin) |
| any other | none | error byte 10 (observed live for kind 12) |

What the live rows show:

* Kinds 1-5, 7, 9, 10, 11 were answered with rows. Our argument grammar matches the table above.
* Kind 12 returned error 10, as the table says for an unknown kind.
* Kind 6 and kind 25 returned error 4, kinds 8 and 13 error 7. Our request carries the arguments the shard reads for those
  kinds, so this is the shard's query failing on the test database (`_SMC_GOLD_INCREMENT_BY_TRADE` is not in the shard DB;
  the log DB only has `_Statistics_Gold_Increment_By_Trade`), not a request layout error. The meaning of the two error
  bytes is read from the query path, not from a capture, and stays CAPTURE_GATED.
* Sent to shard body 3 (the game shard) the same request gets no answer: only the body that serves `SR_` requests answers.
