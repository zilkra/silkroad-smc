# SR_UserPunishment.dll — message inventory

Source: `SR_UserPunishment.dll` (Ghidra export of the retail
`SMPlugins\SR_UserPunishment.dll`). Every line number below was read in that export.

Framework facts used here:

* `CreatePlugin` @ SR_UserPunishment.dll stores the plugin's `ISMNet`
  (`DAT_1008ada0 = *(int **)(param_1 + 4)`) and **derives a second object** from it
  (`DAT_1008ada8 = (**(code **)(*DAT_1008ada0 + 0x2c))()`). Single messages are allocated with
  `(**(code **)(*DAT_1008ada0 + 8))(opcode)` and sent with `+0x10`; the multi-part (`0x600d`) path goes through
  `DAT_1008ada8` slots `+0x48` (take a part), `+0x50` and `+0x4c` (`FUN_1001adf0`).
* Append helpers: `FUN_10009ae0(ptr)` copies `DI` bytes (width register-borne, so call sites do not show
  it), `FUN_10009a70()` appends a length-prefixed string `[u16 len][bytes]`.
  On the multi-part path `FUN_1001abd0(ptr,n)` takes the width as an **explicit argument** and
  `FUN_10009660()` appends a `[u16 len][bytes]` string (length via `lstrlenA`), so the `0x7408` request below is the
  only message in this DLL whose widths are all fixed by the export.
* Read helpers: `FUN_1001ac70(dest,n)` (explicit n, spans parts), `FUN_100091c0()` (one byte)
  and `FUN_100098b0()` (a `[u16 len]` string into an `std::string`).
* Two windows with **two different handler tables**:
  * `CPunishmentWindow` (ctor `FUN_10003db0`, vftable) clears its table with
    `_memset(param_1 + 0x23, 0, 0x3fffc)` and dispatches at `param_1 + 0x8c + opcode*4` (function `FUN_10004340`), so **`opcode = tableIndex - 0x23`**; it registers `0xb42a` (→ `0xb407`) and
    `0xb42b` (→ `0xb408`).
  * `CUserListWindow` (ctor `FUN_10009e60`, vftable) clears with `_memset(param_1 + 0x1f, 0, 0x3fffc)`
     and dispatches at `param_1 + 0x7c + opcode*4` (function `FUN_1000a1b0`), so
    **`opcode = tableIndex - 0x1f`**; it registers `0xb425` (→ `0xb406`).
  The two bases are cross-checked by the answer rule `0x7407 + 0x4000 = 0xb407` and `0x7408 + 0x4000 = 0xb408`.

## What the plugin is

SR_UserPunishment is the **account/user block (punishment) console**: it looks a user up by user id or by a free-text
query, shows the user list with a block state, and registers, updates or lifts a block, optionally mailing the player.
The strings show the whole surface: the user-list columns
`"Status\tUserJID\tUserID\tBlockType\ttimeBegin\ttimeEnd\r\n"` (with `"UserList"` and
`"CharInfo"`) and the three states `"normal"` / `"expired"` / `"blocked"` (used, also as
`"Normal\t"`, `"expired\t"`, `"blocked\t"`); the punishment form (`"BlockType"`, `"BlockStartTime"`, `"BlockEndTime"`,
`"PunishTime"`, `"SerialNo"`, `"Select Punishment Type"`, `"please select template"`); its input checks
`"please type user id"`, `"user id is under 128 bytes"`, `"user jid is 0"`,
`"SerialNo is not 0"`, `"SerialNo is 0"`, `"please select punishment type"`,
`"please select shard"`;
the results `"cannot find user"`, `"successfully punishment registered"`, `"successfully punishment
updated"`, `"cannot register punishment"`, `"query punishment failed.."`, `"query content user account
failed.."`, `"query result is limited to 100"`; and the mail hook (`"cannot load MailSender.dll : sending email is
disabled"`, `"cannot open SMC_Punishment.cfg : sending email is disabled"`, `"cannot find SendMail Procedure …"`,
`"SendMail"`, `"Email_Template"`, `"subject"`). The window class names are `CPunishmentWindow` and
`CUserListWindow`; the plugin's own name string is `"SR_UserPunishment"`.

## Messages

Direction `send` = the plugin writes it; `recv` = opcode registered in one of the two windows' handler tables.

| Direction | Opcode | Name (descriptive) | Body layout (field: type, in order) | Export function + line | Confidence |
|---|---|---|---|---|---|
| send | `0x600d` (multi-part, inner `0x7408`) | register / update a punishment | part header (1 byte + 2 bytes + inner opcode word at msg `+0x1e`, `FUN_1001af70` writes `0x7408` there, so the inner opcode is proven), then the payload: `job: u8`, `serialNo: u32`, `userJid: u32`, `blockType: u8`, `template/serial string: [u16 len]bytes`, `shardId: u16`, then five more `[u16 len]bytes` strings, then four 16-byte date-time fields taken from the date pickers `0x405`, `0x407`, `0x409`, `0x40b` | `FUN_10005480` (register, new punishment), `FUN_10005ae0` (update, existing serial) | HIGH on every width (all literal arguments of `FUN_1001abd0`/`FUN_10009660`) and on the field order; CAPTURE_GATED on the meaning of the leading `u8` (`job` 0 = register / 1 = update is the natural reading — the two sites differ only in their pre-checks `"SerialNo is not 0"` vs `"SerialNo is 0"` — but the export never compares it) and on the contents of the 16-byte date blocks |
| send | `0x7407` | query the punishments of one user id | `userId: [u16 len]bytes` | `FUN_100043a0` (opcode, one `FUN_10009a70` string append, send) | HIGH (single field; the text box is read and rejected above 128 bytes) |
| send | `0x7405` | query the user list by a search string | `flag: 1 byte` (a single-byte stack slot), `query: [u16 len]bytes` (`FUN_10009a70`) | `FUN_1000a200` | HIGH on the string; CAPTURE_GATED on the leading 1-byte field (it is addressed as a byte, but its value is set earlier in the same function and the export does not show the assignment) |
| recv | `0xb407` | punishment list of one user | `result: u8` (only `1` is handled), `userJid: u32` (`-1` = `"cannot find user"`), five `[u16 len]bytes` strings (displayed in controls `0x412`-`0x416`), `more: u8`, then per record `0x84c` (2124) bytes + `u8` next flag | handler `FUN_10004510` | HIGH on the head, the five strings and the record size; CAPTURE_GATED on the 2124-byte record's contents (the export only stores it into a list) |
| recv | `0xb408` | register/update result | `a: u8` (the inline read), `b: u8`; if `a == 1`: `b == 0` → `"successfully punishment registered"`, `b == 1` → `"successfully punishment updated"`; otherwise a third byte is read (through `FUN_100091c0`) and `"punishment job[^2%s^0] is failed : ^2%s"` is printed from the six stacked names `"register"`, `"update"`, `"db error"`, `"user already blocked"`, `"invalid serialno"`, `"invalid job"` | handler `FUN_10006310` | HIGH on the three 1-byte reads and on the two success texts; CAPTURE_GATED on which byte indexes the six-name table (the indexing arithmetic is inside `FUN_100091c0`'s caller and lost) |
| recv | `0xb406` | user-list page | `status: u8` (`1` = refresh the list); **only** when status == 1 it reads `more: u8` and per iteration a **`0xa5` (165) byte record** + `u8` next flag. The record's `+4` NUL-terminated char buffer is the user id (corrected: it is a plain `char[]`, not a `[u16 len]` string), `+0x84` byte = block state (`0` → `"normal"`, else `"blocked"`/`"expired"`), `+0x85`/`+0x89`/`+0x8b`/`+0x8f` = the first block period and `+0x95`/`+0x99`/`+0x9b`/`+0x9f` = the second | handler `FUN_1000a3c0` | HIGH on the status/flag/record size; CAPTURE_GATED on the rest of the 165-byte record (only the offsets listed are used) |

## Request → answer pairing and result codes

| Request | Answer | Notes |
|---|---|---|
| `0x7407` | `0xb407` | `0x7407 + 0x4000`; registered only by `CPunishmentWindow`, the window that sends it |
| `0x600d` → inner `0x7408` | `0xb408` | `0x7408 + 0x4000`; registered only by `CPunishmentWindow`, the window whose two submit paths build `0x7408` |
| `0x7405` | *(none)* — `CUserListWindow` registers `0xb406`, which is `0x7406 + 0x4000` | the answer the user list actually consumes is `0xb406`, but this DLL never sends a `0x7406`. Either the division manager answers `0x7405` with `0xb406`, or `0xb406` is an unsolicited push. Open question 1 |

Result / error codes the export does fix:

* `0xb407`: the first byte must be `1` for the body to be parsed; `userJid == -1` prints `"cannot find user"`.
  No other value of the first byte is tested, so its other meanings are not fixed here.
* `0xb408`: `a = 1` + `b = 0` → registered; `a = 1` + `b = 1` → updated; any other combination prints
  `"punishment job[^2%s^0] is failed : ^2%s"` and maps `b` to a UI state code — `7` when `b == 0`,
  `10` when `b == 1`, `14` otherwise. The six failure/job names printed by the log are
  `"register"`, `"update"`, `"db error"`, `"user already blocked"`, `"invalid serialno"`, `"invalid job"`, selected by the third byte read.
* `0xb406`: `1` = a fresh page (the list is reset); any other value is treated as "no page" and only the
  loop is entered.
* Send-side refusals (never reach the wire): `"please type user id"`, `"user id is under 128 bytes"`, `"pleaze type query string"`, `"user jid is 0"`, `"SerialNo is not 0"`,
  `"SerialNo is 0"`, `"please select punishment type"`, `"please select shard"`.

## Live check on the retail test server (2026-12-11)

Label: accepted by retail server (register request, `_Punishment` row read back before the restore).


Reads: `0x7405` list answered `0xb406 {01, 00}` (no match); `0x7407` for user name `test` answered a `0xb407`
with 0 punishments (our verb argument is the user NAME, not the jid).

Register (`0x600d` inner `0x7408`, job 0, serial 0, block type 1, template `T`, shard 3, five texts, four dates).
The server inserted one `_Punishment` row. This fixes how the fields map:

| Request field | Column |
|---|---|
| serial (0) | `SerialNo` (the server assigns it) |
| user jid | `UserJID` |
| block type | `Type` |
| the `template` string | `Executor` |
| shard id | `Shard` |
| text1, text2, text3, text4, text5 | `CharName`, `CharInfo`, `PosInfo`, `Guide`, `Description` |
| date1, date2, date3, date4 | `RaiseTime`, `BlockStartTime`, `BlockEndTime`, `PunishTime` |

The 16-byte date is **six `u16` words: year, month, day, hour, minute, second**, then four bytes (sent as zero).
Sending `ea07 0c00 0500 0b00...` stored `12/05/2026 11:00:00`; it is not a Windows SYSTEMTIME (no day-of-week word).

The answer was `0xb408 {02, 00, 01}` (failed) although the row was inserted and `_BlockedUser` stayed empty.
Why the server reports failure is **settled by reading the stored procedure**: `_RegisterPunishment` inserts the
`_Punishment` row, then looks the user up in `sr_member1` (a legacy member table) and returns -2 when it finds none.
The test account database has no `sr_member1` table, so the procedure fails after the insert and the GlobalManager
answers failure. The layout of the request is not the cause, since every field landed in its column. A success answer
`0xb408 {01, 00}` was not seen: it needs `sr_member1` to exist, and creating it was out of scope. The meaning of the
reason byte (open question 6) stays CAPTURE_GATED.


## Open questions

1. **`0x7405` vs `0xb406`.** The arithmetic pairing of the only user-list request (`0x7405`) would be `0xb405`,
   yet `CUserListWindow` registers `0xb406` and its handler clearly parses a user-list page. Either the answer
   opcode is not the `+0x4000` one here, or the manager pushes `0xb406` on its own. A capture of one user-list search
   settles it.
2. **The `job` byte of `0x7408`.** Two code paths build byte-identical payloads and differ
   only in their checks on the serial number, so the leading byte is almost certainly "register (0) / update (1)", but
   the export never compares it before writing it.
3. **`0x7405` leading byte.** Addressed as a one-byte stack slot and appended before the string, but the value
   stored into it earlier in `FUN_1000a200` is not visible in the export (only its use).
4. **`0x7408` part header.** The three quarters appended before the payload in `FUN_1001adf0` go through
   `FUN_10009ae0`, i.e. their widths are register-borne; only the fact that the inner opcode lands at message `+0x1e`
   is certain (compared with the receive side, which reads `+0x1e` for multi-part answers, e.g.).
5. **Record contents.** Only the offsets listed above are used out of the 2124-byte `0xb407` record and the 165-byte
   `0xb406` record.
6. **`0xb408` reason table indexing.** The six names are pushed onto the stack as an array; the byte read
    is stored through a pointer computed by the caller, and that arithmetic is not in the export.
7. **`DAT_1008ada8`.** The second object obtained is used only for the `0x600d` path (`+0x48`, `+0x4c`,
   `+0x50`). Its full slot set was not enumerated; slot `+0x2c` of the `ISMNet` is what produces it.
8. **`0x1004`-style framework traffic.** No handler outside the two windows' tables was found, but the plugin links the
   usual console-framework code (`"SMCTabWindow"`, `"someone about to allocate msg already in use !!!"`), so console
   heartbeat messages may bypass the tables.
