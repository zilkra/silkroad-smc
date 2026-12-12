# SR_UserLog.dll — message inventory

Source: `SR_UserLog.dll` (Ghidra export of the retail `SMPlugins\SR_UserLog.dll`).
Every line number below was read in that export.

Framework facts used here:

* `CreatePlugin` @ SR_UserLog.dll stores the plugin's `ISMNet` (`DAT_100cd2a4 = *(int **)(param_1 + 4)`)
  and a *second*, console-side object (`DAT_100cd2a0 = *(undefined4 *)(param_1 + 8)`). All sends go through
  `DAT_100cd2a4`: `(**(code **)(*DAT_100cd2a4 + 8))(opcode)` allocates a message, `+0x10` sends it.
* Append helpers (both write at message `+0x1034`, cursor `+0x103e`, limit `+0x104c`, and fix the length field at
  `+0x1054` — body of `FUN_10010a00`):
  * `FUN_10010a00(ptr)` — copies **`DI` bytes**; the width is passed in a register, so the *call site* does not show it. This is the reason several send layouts below are CAPTURE_GATED on widths.
  * `FUN_10010a70()` — appends a length-prefixed string `[u16 len][bytes]` (`lstrlenA` then `FUN_10010a00` of the length
    then of the bytes).
* Read helper `FUN_10043ad0(dest, n)` — copies exactly `n` body bytes (arity is always explicit, e.g. `0xa0`,
   `0x10`), so receive layouts are fixed by the export.
* Handler table: cleared in every window constructor with `_memset(param_1 + 0x1f, 0, 0x3fffc)`
  (`param_1` is `undefined4 *`, so the table base is byte `0x7c`).
  Dispatch is `handler = *(code **)(param_1 + 0x7c + opcode*4)` (same dispatcher re-emitted), and its second branch reads the inner opcode of a multi-part `0x600d` message from `+0x1e`.
  Therefore **`opcode = tableIndex - 0x1f`**, which the registrations below confirm against the request/answer
  `+0x4000` rule (`0x8020 → 0x8001` answers `0x4001`, `0xb423 → 0xb404` answers `0x7404`, …).

## What the plugin is

SR_UserLog is the shard **user-log viewer**: five independent log windows that each ask a ShardManager for a page of
records and lay them out in a list. The window classes are `CCashLogWindow`, `CGameLogWindow`,
`CServerEventLogWindow`, `CSiegeLogWindow`, `CSMLogWindow`, and the formats show what each page holds:
the cash log's columns `"\tUserName"`, `"\tItemName"`, `"\tServer"`, `"\tCount"`, `"\tCash"`; the game
log's item/economy lines (`"Buying Item From NPC Shop[^4%s^0]"`, `"DROP Gold: ^4%d^0, Remained Gold: ^2%s^0"`,
`"Learn Skill[^2%s^0]-Level^4%d^0"`, `"Login/Logout"`, `"GM Command"`, `"Unknown Event Log [^2%d^0]"`);
the server-event log (`"query ServerEventLog failed"`, `"UnknownLogType"`); the siege log
(`"query SiegeLog failed"`, `"Siege Struct Name : ^2%s^0"`, `"Unknown Event Log [^2%d^0]"`, and the
`"Enroll Offense Siege Request! Guild Name : ^2%s^0"` / `"Enroll Defense Siege Request! …"` family);
and the SMLog (server-operator command log,
columns `"UserName"`, `"\tCatagory"`, `"\tDateTime\r\n"`, `"query SMLog failed"`,
`"query SMLOG count is limited : ^2100"`). A modal dialog `CItemSerialHistoryDlg` shows an item's
serial history (`"Show History by Serial"`, `"Copy Serial To Clipboard"`).
Every request is a `0x7203` relay to the ShardManager of the selected server row (the target body id is read from
`record + 0x226`, e.g.) plus one direct `0x7404` request to the division manager; the answers come back
as `0x80xx` / `0xb404` and are demultiplexed by the five windows' handler tables.

## Messages

Direction `send` = the plugin writes it; `recv` = opcode registered in one of the five windows' handler tables (see
above).

| Direction | Opcode | Name (descriptive) | Body layout (field: type, in order) | Export function + line | Confidence |
|---|---|---|---|---|---|
| send | `0x7203` inner `0x400b` | cash-log page query | `targetBodyId: u16`, `innerOpcode: u16 = 0x400b`, then three `[u16 len][bytes]` strings | `FUN_10001690` (bodyId masked to 16 bits, inner opcode `0x400b`) and `FUN_10001d30` (`0x400b`) | HIGH on the envelope and the inner opcode (the mask `& 0xffff` proves the body-id width); CAPTURE_GATED on which three strings they are — reads a text box with `GetWindowTextA(...,0x7f)` and pull two values through `FUN_1003db40`, but the append widths come from `DI` |
| send | `0x7203` inner `0x4001` | game-log query (serial / account / character / period variants) | `targetBodyId: u16`, `innerOpcode: u16 = 0x4001`, then a per-site tail of 1-byte selectors / fixed fields followed by **four** `[u16 len][bytes]` strings (two raw `FUN_10010a70` appends and two `std::string` appends through `FUN_10020180`), and for the two serial-history sites a trailing u32 record limit (corrected: the 2-string reading missed `FUN_10020180`) | `FUN_10012000` (alloc opcode passed in a register, inner opcode `0x4001`, two fields addressed as the bytes `&uStack_d4+3` / `&uStack_d4+2`, four strings, an extra byte set to `0x32` when `uStack_d4._3_1_ == 4` @:15900-:15904), `FUN_100127a0` (serial history: bodyId, `0x4001`, two byte fields, two raw strings, two std::string appends, then the 30-item limit `param_1[0x1004c] = 0x1e`), `FUN_100138c0` (bodyId, `0x4001`, two fixed fields, four strings onwards), `FUN_10020820` (bodyId, `0x4001`, two fixed fields, four string appends, one fixed field; the serial is formatted `"%I64d"`) | HIGH on the envelope, the inner opcode and the string encoding; CAPTURE_GATED on the width/number of the leading selector fields at each site (all go through `FUN_10010a00`, whose width is register-borne), the `0x32` marker is written as a u16 (reuses the u16 opcode slot), and CAPTURE_GATED on the record-limit width / (an `int` object field -- u32) **Live (2026-12-12) with the ShardManager reader (SR_ShardManager.exe.bn.c sub_46ffd0 / sub_470130):** `[u8 type][u8 category][4 strings]`, plus a u32 when type == 4 (a missing u32 is refused with error byte 5, so the marker is a u32, not a u16, and is the TOP limit). Types: 1 = char events (string1 = character NAME, strings 2/3 = from/to times; category = an EventID group: 0 = ids 1,2,3; 1 = 4,5,6,9,11; 2 = 0x13..0x15;... 9 = CharID 0 / id 0xc7), 2 = item events of a character (string1 = character name; category = an Operation group: 0 = 40,41 + 10,15; 1 = 30,31,34;...), 3 = char events with an extra EventID range, 4 = item serial history (string4 = the serial, strings 2/3 = from/to, u32 = limit; string1 may be empty). Any other type answers error byte 10; an unknown character answers error byte 6; the date strings must be valid (empty strings make the SQL fail, and the shard answers nothing useful). Accepted by retail server |
| send | `0x7203` inner `0x4018` | server-event-log page query | `targetBodyId: u16`, `innerOpcode: u16 = 0x4018`, three fixed fields (u32 cursor, u16 shard, u8), two `[u16 len][bytes]` strings | `FUN_10022870` (bodyId, `0x4018`, three fields, two strings), `FUN_10022bd0` (bodyId — passed as `undefined2 *`, so u16 is proven here — `0x4018`, three fields, two strings) | HIGH on envelope + inner opcode + u16 body id. **CORRECTED live (2026-12-12): the fixed fields are u32, u32, u8** (the ShardManager reader sub_47b390 reads cursor id, server event id, log-type selector; the earlier u16 field made every request unanswerable), then two `[u16 len]` date strings. The u8 selects the `LogType` group: 0 = types 1,2 (start/end), 1 = type 3 (completion), 2 = type 4 (reward), 0xff = all. Accepted by retail server |
| send | `0x7203` inner `0x400e` | siege-log page query | `targetBodyId: u16` (masked `& 0xffff`), `innerOpcode: u16 = 0x400e`, two fixed fields (u32 cursor, u8), two `[u16 len][bytes]` strings | `FUN_10023de0` (bodyId, `0x400e`, two fields, two strings); second site `FUN_10024360` (bodyId, then two stack-word fields — the first of which holds the inner opcode — one field, two strings) | HIGH; the first field is the **fortress id** (the SQL is `WHERE FortressID = %d`), not a paging cursor, and the u8 selects an EventID group (0 = ids 1,2; 1 = one id; 2/3 = four ids;...). Widths u32, u8 confirmed by the ShardManager reader (sub_47f340). Accepted by retail server with fixture rows |
| send | `0x7404` | SMLog page query (direct to the division manager, not relayed) | `[u16 len][bytes]`, one fixed field, two more `[u16 len][bytes]` | `FUN_10025a00` (opcode, string, fixed field, two strings) | **CORRECTED live (2026-12-12): `[u16 len]user id, [u8 category], [u16 len]begin, [u16 len]end`** — the middle field is ONE byte (GlobalManager reader sub_448030; `exec _GetSMLog @nCatagory, @szUserID, @szBeginDate, @szEndDate`), not a u32. The u32 version shifted both date strings and the server answered an empty page, which the 2026-12-11 run mistook for acceptance. Accepted by retail server (100 records) |
| recv | `0x8001` | game-log page answer | `result: u8` (`2` = `"query error : ^2unknown"`; on `2` one error byte follows and the body ends), `type: u8` (the page type, the switch), `unused: u8` (overwritten at once by the count, dead), the page-wide type applies to every record, `count: u16`; then `count` records, each shaped by that `type`: type 1 or 3 → `0x10` bytes + `1` byte + `u32` + `u32` + **two** `[u16 len]bytes` strings; type 2 → the 44-byte record of `FUN_10010d30` (8, 0x10, 4, 4, 1, 1, 1, 1, two strings, then 8 more); type 4 → the same 44-byte record (`FUN_10013670` only initialises the list object and reads nothing -- corrected); any other type reads no record bytes (switch default); when `count != 0` one trailing `[u16 len]bytes` string follows the records | handler `FUN_10012f50` | HIGH on the head, the count width, the trailing string and the type branches (every size is a literal argument of `FUN_10043ad0`/`FUN_10020370`); **field meanings settled live (2026-12-12)**: the 16-byte time is an ODBC timestamp struct (six u16 year..second, then a u32 fraction in nanoseconds); type 1/3 = `_LogEventChar` (u8 EventID, u32 Data1, u32 Data2, then EventPos and strDesc); type 2/4 = `_LogEventItem` (u64 Serial64, time, u32 ItemRefID, u32 dwData, u8 TargetStorage, u8 Operation, u8 Slot_From, u8 Slot_To, EventPos, strDesc, then the 8-byte tail = Gold). The third header byte is the request's category echoed back. Accepted by retail server |
| recv | `0x800b` | cash-log page answer | `result: u8` (`2` = `"query error : ^2db query failed"`), `x: u8`, then a `more: u8` flag and per iteration a **160-byte (`0xa0`) record**; the first record's first five `short`s are a date/time (`"%d-%d-%d %02d:%02d"`) | handler `FUN_10001e60` | HIGH on the flag/record size; CAPTURE_GATED on the rest of the 160-byte record |
| recv | `0x8018` | server-event-log page answer | `result: u8` (`2` = `"query ServerEventLog failed"`), `x: u8`, `count: u8`, then `count` records of `u32` + `0x10` bytes + `u8` + `u8` + one `[u16 len]bytes` string, then -- when `count != 0` -- one trailing `[u16 len]bytes` string, then `"^2%d^0 log found"` -- corrected: the string appends were missing from the first reading | handler `FUN_10022e30` | HIGH on the layout. **Live 2026-12-12: the record is u32 `ID`, 16-byte timestamp, u32 `ServerEventID`, u8 `LogType`, `[u16 len]` strDesc** (the writer, SR_ShardManager.exe.bn.c sub_47bec0, sends a u32 and a byte where this export shows two single bytes), then the trailing time string. Accepted by retail server |
| recv | `0x800e` | siege-log page answer | `result: u8` (`2` = `"query SiegeLog failed"`), `x: u8`, `count: u16`, then `count` records of `u32` + `0x10` bytes + `u8` + `u32` + `u32` + `u32` + one `[u16 len]bytes` string, then -- when `count != 0` -- one trailing `[u16 len]bytes` string -- corrected: the string appends were missing from the first reading | handler `FUN_100240d0` | HIGH. **Fields settled live (2026-12-12):** the record is the `_LogEventSiegeFortress` row: u32 `FortressID`, 16-byte timestamp, u8 `EventID`, u32 `CharID`, u32 `Data1`, u32 `Data2`, strDesc. Accepted by retail server with fixture rows |
| recv | `0xb404` | SMLog page answer | `result: u8` (`2` = `"query SMLog failed"`), then a `more: u8` flag and per iteration a **`0x191` (401) byte record** plus a `u8`; the record's `+0x80` byte is a category | handler `FUN_10025f60` | HIGH on the flag/record size; the 401-byte record is the `_SMCLog` row, **settled live**: char[128] user id +0x00, u8 category +0x80, char[256] log text +0x81, 16-byte timestamp +0x181. Accepted by retail server |
| recv | `0xb203` | relay result for every `0x7203` sent by the game-log window | decoded console-side at `SMC.exe.c:27596-27651` (FUN_00423ee0), see `console-session.md` c3/c4; the plugin handler (`&LAB_10013b90`) was not decompiled | registered | HIGH (envelope per console-session.md; result 2 = `{02, u16 body, u16 opcode}`) |

## Request → answer pairing and result codes

| Request | Answer | Notes |
|---|---|---|
| `0x7203` → inner `0x400b` | `0x800b` | `0x400b + 0x4000`; the cash-log window's only registered answer is `0x800b`. Result byte `2` = DB query failed |
| `0x7203` → inner `0x4001` | `0x8001` | `0x4001 + 0x4000`; game-log window registers `0x8001`. Result byte `2` = `"query error : unknown"` |
| `0x7203` → inner `0x4018` | `0x8018` | `0x4018 + 0x4000`; server-event window registers only `0x8018`. Result byte `2` = `"query ServerEventLog failed"` |
| `0x7203` → inner `0x400e` | `0x800e` | `0x400e + 0x4000`; siege window registers only `0x800e`. Result byte `2` = `"query SiegeLog failed"` |
| `0x7404` | `0xb404` | `0x7404 + 0x4000`; SM-log window registers only `0xb404`. Result byte `2` = `"query SMLog failed"` |
| `0x7203` (any) | `0xb203` | relay result, registered only by the game-log window; decoded at `SMC.exe.c:27596` per `console-session.md` |

Result / error codes the export does fix:

* Every `0x80xx` / `0xb404` handler reads **one result byte first and compares it with `2`**: `2` = the shard-side query
  failed, and each window prints its own text (`"query error : ^2db query failed"`, `"query error : ^2unknown"`, `"query ServerEventLog failed"`, `"query SiegeLog failed"`, `"query SMLog failed"`).
  No other result value is tested anywhere, so the meaning of the other values is not fixed by this export.
* `0x800b` additionally stops reading when the first record pointer is null or fewer than 100 records arrived, which is a local guard, not a wire code.
* The `"blocked. wait for response"` / `"blocked. wait for response or timeout[%d]"` texts are re-entrancy guards on the send side; `FUN_10022870` also keeps a 5000 ms window
  (`if (4999 < GetTickCount() - param_1[0x1003a])`).
* `"plz launch ShardManager[%d]"` and `"Not found Shard[%d]"` are
  pre-send checks: the relay is only built when the selected server row exists and its module type is 4 or 5
  (`*(int *)(puVar3 + 8) != 4 && != 5`).

## Open questions

1. **Append widths.** `FUN_10010a00` takes its byte count in `DI`, so a send site alone does not show
   the width of a fixed field. The widths of the 0x4018 (u32, u16, u8), 0x400e (u32, u8) and 0x4001 marker (u16)
   fields are fixed by the codec and the answer handling; the selector widths of the other 0x4001 sites and the
   record-limit width remain unproven until one capture of each family.
2. **The three/four strings per request.** They are `[u16 len][bytes]` for sure, but which UI control
   feeds each one is not recoverable here: the strings are built by `FUN_10005e70`/`FUN_100050b0` from text boxes
   (`GetWindowTextA`) and from `FUN_1003db40`/`FUN_1003dae0`/`FUN_1003db00` (server/shard/date pickers).
3. **Alloc opcode.** `(**(code **)(*DAT_100cd2a4 + 8))()` is called with the opcode in a register; every other
   site in this DLL passes `0x7203`, so the assumption is safe but unproven.
4. **`0x4001` family is overloaded.** Four different send sites use `0x4001` with visibly different tails (serial
   history, account/character search, `%I64d` serial format, selector-based). Either the
   tail is variable (a query descriptor) or these are different query kinds sharing one opcode; the export cannot
   separate them.
5. **`0xb203` plugin handler.** `&LAB_10013b90` was never decompiled; the relay result layout itself is known from the console (`SMC.exe.c:27596`, `console-session.md`).
6. **Record contents.** The 160-byte cash record, the 401-byte SMLog record and the game-log record's type-4 extra
   block are only partially used by the export; only the used offsets are given above.
7. **`0x8018`/`0x800e` count widths differ** (`u8` versus `u16`). This is read from the export as
   written but is worth one capture to rule out a decompiler artifact.
8. **Second interface.** `DAT_100cd2a0` (set) is used for server-list lookups
   (`(**(code **)(*DAT_100cd2a0 + 0x24))(serverId)`) — console-side, not a wire message, but its
   full slot set was not enumerated.

## Live check on the retail test server (2026-12-11)

Label: accepted by retail server for the siege and SM-log reads; the cash-log and server-event-log requests got no answer
(not an acceptance).

* Siege log (`0x4004`) and SM log answered. The game-log request answered `query error : unknown (error byte 10)`, which is
  the shard's error byte for a request it does not map to a query.
* Cash log (`0x7203` inner `0x400b`): no answer in 10 s, twice, with a working control leg. The retail ShardManager
  registers no handler for inner `0x400b` (its handler table has `0x400a` and `0x400c` but not `0x400b`), so the shard
  drops it. Still CAPTURE_GATED: which module serves the cash log.
* Server-event log (inner `0x4018`): no answer in 10 s, three times. The retail handler exists (`sub_4171a0`) and hands the
  request to an asynchronous query job (`AQ_ServerEventLog`); the job logs "Query Failed" and sends nothing when its
  query fails. Whether our field layout (u32, u16, u8, two strings) is right therefore cannot be told from this cluster.
  Still CAPTURE_GATED.

## Live results on the retail test server (2026-12-12)

Reads ran against a retail test server with its own test databases. Its server-event and siege tables were empty, so two
fixture rows each were inserted into the test log database for the run and removed afterwards (identical row counts and
checksums before and after).

| Operation | Request | Result | Label |
|---|---|---|---|
| game log, type 1 | `0x7203` body 7 inner `0x4001` `[1][0]` RyuzakiW | 1 record (EventID 1), equals the `_LogEventChar` row incl. time to the millisecond; category 1 returned 50 (the TOP 50 cap of 99 rows) | accepted by retail server |
| game log, type 2 | `[2][1]` test27 | 6 records, equal to the 6 `_LogEventItem` rows with Operation 30 (serial, item id, slots decoded) | accepted by retail server |
| game log, type 4 | `[4][0]`, serial, limit 50 | 1 record for the serial; without the u32 limit the shard answers error byte 5 | accepted by retail server |
| game log, bad type / unknown character | type 0 / `3` | error byte 10 / error byte 6, `0x8001 {02, n}` | answered with an error by retail server (not a layout error) |
| cash log | `0x7203` inner `0x400b` | no answer in 10 s | CAPTURE_GATED: no module of the retail cluster handles inner `0x400b` (the ShardManager's table has `0x400a`/`0x400c` only; GM's `0x400b` is an unrelated GS message) |
| server event log | inner `0x4018` `[u32 0][u32 5][u8 0]` + times | 1 record with the fixture row (ID, time, ServerEventID 5, LogType 2, text) and the trailing time string; selector 1 returned the LogType 3 row; an event id without rows returned 0 records | accepted by retail server (layout corrected from u32,u16,u8 to u32,u32,u8) |
| siege log | inner `0x400e` `[u32 1][u8 0]` + times | 2 records (fortress 1, EventID 1 and 2, char id, data1, data2, text) equal to the fixture rows; fortress 2 returned 0 | accepted by retail server |
| SM log | `0x7404` `["admin"][u8 9]` + times | records decoded from the `_SMCLog` rows (user, category, text, time); with category 0 and no user, 100 records (the procedure's TOP 100) | accepted by retail server (layout corrected: the middle field is one byte) |

Which columns decode cleanly: every column of the game-log (types 1-4), server-event, siege and SM-log records (see the
rows above). Still CAPTURE_GATED: the cash-log request and its 160-byte answer record (no handler in this cluster), the
exact EventID/Operation meaning of each category value (read from the server's SQL, not named), and the cash log's
module.

The `_SMCLog` table grows with every console session (login, logout and each query are logged by the GlobalManager), so
the run restores it from its backup at the end.

