# Security.dll — message inventory

Source: `Security.dll` (Ghidra export of the retail `SMPlugins\Security.dll`).
Every line number below was read in that export.

Framework facts used here:

* `CreatePlugin` @ Security.dll stores the plugin's `ISMNet` (`DAT_10084dd0 = *(int **)(param_1 + 4)`),
  the console-side object (`DAT_10084dcc`) and a third object derived from the net interface
  (`DAT_10084dd8 = (**(code **)(*DAT_10084dd0 + 0x2c))()`, unused for the messages below).
  Sends are `(**(code **)(*DAT_10084dd0 + 8))(opcode)` … `(**(code **)(*DAT_10084dd0 + 0x10))(msg)`.
* Append helpers: `FUN_10002d80(ptr)` copies `DI` bytes (width register-borne, so most call sites do not
  fix a width) and `FUN_10003a20()` appends a length-prefixed string `[u16 len][bytes]` (`lstrlenA` then
  `FUN_10002d80` of the length then of the bytes). `FUN_10011ba0()` returns a pointer to a string of the
  selected list row, which the following `FUN_10003a20()` appends.
* Read helpers: `FUN_10016200(dest,n)` (explicit n) and `FUN_10002c10()` (exactly one byte).
* **Two windows, both with table base `0x1f`** (i.e. byte `0x7c`), so `opcode = tableIndex - 0x1f`:
  * `CSecurityDescriptionWindow` (ctor `FUN_10001490`, vftable) clears and registers
    `0xb31f`…`0xb324`, `0xb326`, `0x3325` → opcodes `0xb300`-`0xb305`, `0xb307` (all → `&LAB_10001ae0`)
    and `0x3306` (→ `FUN_10002450`).
  * `CUserSecurityGroupWindow` (ctor `FUN_10004b90`, vftable) clears and registers
    `0xb41f`-`0xb422` → opcodes `0xb400`-`0xb403`.
  * Dispatch is `handler = *(code **)(param_1 + 0x7c + opcode*4)` (`CSecurityDescriptionWindow`,
    `CUserSecurityGroupWindow`), the second branch reading a multi-part message's inner opcode at `+0x1e`.
  The base is cross-checked by the request/answer rule: `0x7300 → 0xb300`, `0x7400 → 0xb400`, `0x7402 → 0xb402`,
  `0x7403 → 0xb403` (all registered and all sent by the matching window).

## What the plugin is

Security is the **console-account / permission manager**. It has two pages: a user page (`"Add User"`,
`"Delete User [%s]"`, `"ChangePassword User [%s]"`, `"ChangeSecurityGroup User [%s]"`, the user
record fields `"UserID"`, `"Password"`, `"Organization"`, `"PrimarySecurityID"`, `"ContentSecurityID"`,
`"GrantedSecurityIP"`, `"SSNumber1"`, `"SSNumber2"`, `"RoleDesc"`, `"Serial"`, plus `"User Security"`,
`"user list copy to clipboard"` and `"query user count is limited : ^2100"`) and a security-description
page (`"Add SecurityDesciprtion"`, `"Delete [%s]"`, `"Edit Description [%s]"`,
`"Assign [%s] ==> [%s]"`, `"Delete Assign"`, `"Security Description"`). Every operator action is a
request to the division manager; the top-level groups are managed only server-side — `"Add Group"` and
`"Delete Group"` are menu items that only raise
`"this operation is blocked\n\nask to server developer for manual oeration"`, so no message is sent for
them. All requests are sent through one `ISMNet`; nothing in this DLL relays through `0x7203` or uses the multi-part
`0x600d` path.

## Messages

Direction `send` = the plugin writes it; `recv` = opcode registered in one of the two windows' tables.

| Direction | Opcode | Name (descriptive) | Body layout (field: type, in order) | Export function + line | Confidence |
|---|---|---|---|---|---|
| send | `0x7300` | add a security description | `name: [u16 len]bytes`, `description: [u16 len]bytes` (two `FUN_10011ba0` string pointers, each made a `[u16 len]bytes` field by the following `FUN_10003a20()`), send | `FUN_10001c80` (menu case 1, `"Add SecurityDesciprtion"`) | CAPTURE_GATED on the two-string layout/order (from the GlobalManager's reader; the export loses the width register) and on which control feeds each string |
| send | `0x7301` | delete a security description | `descriptionId: u32` (`FUN_10002d80(piVar8)`), send | `FUN_10001c80` (menu case 2, `"Delete [%s]"`) | CAPTURE_GATED on the width/order (HIGH on the opcode); the u32 width is fixed by the peer's reader (sub_446fc0 reads `ID:u32`, `GlobalManager.exe.bn.c`) and matches the row's leading int compared — the console export itself loses the `DI` width (CAPTURE_GATED: width/order from the GlobalManager's reader; the console export loses the width register, FUN_10002d80 takes its byte count from a lost register) |
| send | `0x7304` | assign a description to a security group | `groupId: u8`, `descriptionId: u32` (`FUN_10002d80(pvStack_d4)`, `FUN_10002d80(pvStack_cc)`), send | `FUN_10001c80` (menu case 3, `"Assign [%s] ==> [%s]"`) | CAPTURE_GATED on the width/order (HIGH on the opcode); widths and order are the peer's reader (sub_4474d0 reads `GroupID:u8, DescID:u32`), which also matches the assignment check passing the group selection first — the console export loses both `DI` widths (CAPTURE_GATED: width/order from the GlobalManager's reader; the console export loses the width register, FUN_10002d80 takes its byte count from a lost register) |
| send | `0x7305` | delete a description→group assignment | `groupId: u8`, `descriptionId: u32`, send | `FUN_10002270` (`"Delete Assign"`) | CAPTURE_GATED on the width/order (HIGH on the opcode); the two byte-adjacent sources (`unaff_ESI`, `+1`) are a packed `{u8; u32}` and the peer reads `GroupID:u8, DescID:u32` (sub_447650); the console export loses the `DI` widths (CAPTURE_GATED: width/order from the GlobalManager's reader; the console export loses the width register, FUN_10002d80 takes its byte count from a lost register) |
| send | `0x7307` | edit a security description | `descriptionId: u32` (`FUN_10002d80(piVar8)`) + `description: [u16 len]bytes` (`FUN_10011ba0`, `FUN_10003a20`), send | `FUN_10001c80` (menu case 4, `"Edit Description [%s]"`) | CAPTURE_GATED on the u32 width (HIGH on the trailing string and the opcode); the u32 width is the peer's reader (sub_4477d0 reads `ID:u32, Desc:str`) — the console export loses the `DI` width (CAPTURE_GATED: width/order from the GlobalManager's reader; the console export loses the width register, FUN_10002d80 takes its byte count from a lost register) |
| send | `0x7400` | query the console-user list by a statement | `query: [u16 len]bytes`, send | `FUN_10004f10` (guard `"pleaze type query statement"`) | HIGH |
| send | `0x7401` | add a console user | one `0x206`-byte user record (sets the opcode, allocates, `FUN_10002d80(pvStack_30)`, sends) | `FUN_10005520` and (menu case 1, `"Add User"`) | CAPTURE_GATED on the width (HIGH on the opcode and the record size): the dialog buffer is `_memset(...,0x206)`, the answer record is `0x206`, and the peer needs exactly one 0x206 record. Record offsets are the shared user struct (`+0` jid u32, `+4` user id 128, `+0x84` password 32, `+0xa4` name 16, `+0xb4`/`+0xd4` SS 32 each, `+0xf4` organization 128, `+0x174` role 128, `+0x1f4`/`+0x1f5` two security bytes, `+0x1f6` IP 16); the console export only reads `+4/+0xa4/+0xf4/+0x174/+0x1f4/+0x1f5`, the rest is the peer's `_AddUser`/`_EditUser` formatter (`GlobalManager.exe.bn.c`) (CAPTURE_GATED: width/order from the GlobalManager's reader; the console export loses the width register, FUN_10002d80 takes its byte count from a lost register) |
| send | `0x7402` | delete a console user | `userId: u32` (`FUN_10002d80(pvStack_2cc)`), send | `FUN_10005520` (menu case 2, `"Delete User [%s]"`) | CAPTURE_GATED on the width/order (HIGH on the opcode); the u32 is the peer's reader (one u32 jid) and the record's leading `%d` "Serial" (CAPTURE_GATED: width/order from the GlobalManager's reader; the console export loses the width register, FUN_10002d80 takes its byte count from a lost register) |
| send | `0x7403` | change a console user's password / security group | one `0x206`-byte user record, same site as `0x7401` (sets the opcode, allocates, appends, sends) | `FUN_10005520` (menu cases 3 and 4, `"ChangePassword User [%s]"` and `"ChangeSecurityGroup User [%s]"`, share this site; `FUN_10003de0(...,2)` vs `(...,1)` selects the dialog mode) | CAPTURE_GATED on the width (HIGH on the opcode and on the two callers); the 0x206 record is the peer's `_EditUser` input, and the mode difference lives inside the record (which byte is not fixed by either export) (CAPTURE_GATED: width/order from the GlobalManager's reader; the console export loses the width register, FUN_10002d80 takes its byte count from a lost register) |
| recv | `0xb300`-`0xb305`, `0xb307` | security-description answers (add / delete / assign / unassign / edit) | not decompiled — all seven slots point at the same `&LAB_10001ae0`. The peer answers `{01}` on success and `{02 00}` on a refused statement (the server-side reader, from the GM export), which is the console's own `result == 2` + one-code-byte convention | `&LAB_10001ae0` | opcodes are HIGH (the table); the console's handler body stays CAPTURE_GATED (an implementation parses the opcode and keeps the body verbatim) |
| recv | `0x3306` | "security description data refreshed" push | *(empty)* — the handler reads nothing and only refreshes the lists and logs `"security description data ^4refreshed"` | `FUN_10002450` | HIGH (no read helper is called anywhere in the handler) |
| recv | `0xb400` | console-user list page | `result: u8` (`2` = `"query user fail [%d]"`), then — after the error byte of a `result == 2` answer — `more: u8` and per record **`0x206` (518) bytes** + `u8` next flag. Record offsets used: `+4` user id string, `+0xa4`, `+0xf4`, `+0x174`, `+0x1f4` byte (500 decimal), `+0x1f5` | handler `FUN_10005020` | HIGH on the head, the record size and the flag; the continuation byte is read unconditionally, even after a failure (the peer's `{02 01}` failure body is therefore one byte short of what this reader consumes); CAPTURE_GATED on the rest of the 518-byte record |
| recv | `0xb401` | add-user result | `result: u8`; `2` → `errorCode: u8` (via `FUN_10002c10`) and `"add user fail [%d]"`; otherwise `"^4add user^0 succeeded"` | handler `FUN_100052a0` | HIGH |
| recv | `0xb402` | delete-user result | `result: u8`; `2` → `errorCode: u8` and `"delete user fail [%d]"`; otherwise `"^4delete user^0 succeeded"` | handler `FUN_10005340` | HIGH |
| recv | `0xb403` | change-user result | `result: u8`; `2` → `errorCode: u8` and `"modify user fail [%d]"`; otherwise `"^4modify user^0 succeeded"` | handler `FUN_100053e0` | HIGH |

## Request → answer pairing and result codes

| Request | Answer | Notes |
|---|---|---|
| `0x7300` add description | `0xb300` | `0x7300 + 0xb000`; slot registered, handler `&LAB_10001ae0` |
| `0x7301` delete description | `0xb301` | registered |
| `0x7304` assign description | `0xb304` | registered |
| `0x7305` delete assignment | `0xb305` | registered |
| `0x7307` edit description | `0xb307` | registered |
| `0x7400` query user list | `0xb400` | registered; result byte `2` = `"query user fail [%d]"` |
| `0x7401` add user | `0xb401` | registered; `2` → `"add user fail [%d]"` + one error-code byte |
| `0x7402` delete user | `0xb402` | registered; `2` → `"delete user fail [%d]"` + one error-code byte |
| `0x7403` change password / security group | `0xb403` | registered; `2` → `"modify user fail [%d]"` + one error-code byte |
| — | `0x3306` | unsolicited: refreshes the description lists |
| `0x7302`, `0x7303`, `0x7306` | `0xb302`, `0xb303`, `0xb306` | **no handler and no send**: `0xb302`/`0xb303` *are* registered but this DLL never sends a matching request, and `0xb306` is not registered at all |

Result / error codes the export does fix:

* `0xb400`: `result == 2` → `"query user fail [%d]"` where the `%d` is the **next byte** (`FUN_10002c10`);
  any other value is treated as a normal page. `"query user count is limited : ^2100"` is a local guard
  (`*(int *)(this + 0x40084) == 100`), not a wire code.
* `0xb401` / `0xb402` / `0xb403`: identical shape — one result byte, `2` means failure and is followed by exactly one
  error-code byte which is printed as `[%d]`; every other result byte prints the success text. The numeric error codes themselves are never decoded to text.
* Send-side guards: `"antoher operation is in progress : ^2wait response"` — one request at a
  time per window (`this + 0x40084` is the busy flag); `"are you sure?"` confirmations;
  `"cannot add security description : ^2same name exists"` and
  `"cannot append security description : ^2description already assigned"` are client-side checks that suppress
  the `0x7300` / `0x7304` send; `"pleaze type query statement"` suppresses `0x7400`.

## Open questions

1. **`&LAB_10001ae0`.** All seven `0xb30x` slots share one handler body that this export never turned into a function,
   so the security-description answer layouts (and whether they differ per opcode) are unknown. The UI does distinguish
   the operations (`"cannot find security description [%d]"` exists as a string), so the body at least carries a result.
   The peer answers `{01}` / `{02 00}`; an implementation keeps the body verbatim.
2. **Append widths.** `FUN_10002d80` takes its byte count in `DI`, so the console export alone does not fix the
   width of a non-string field. **Resolved for every send site** from the peer's readers, which
   are the export's own `GlobalManager.exe.bn.c` handlers: `0x7301` u32, `0x7304`/`0x7305` `{u8 group, u32 desc}`,
   `0x7307` `{u32 id, [u16 len]desc}`, `0x7401`/`0x7403` one 0x206 record, `0x7402` u32.
3. **`0x7401` vs `0x7403` distinguishing field.** Cases 3 and 4 of `FUN_10005520` both end at the same send site with
   opcode `0x7403`; only the dialog mode differs (`FUN_10003de0(...,2)` vs `(...,1)`), and how
   that mode reaches the wire is inside the appended record.
4. **`0x7302` / `0x7303` / `0x7306`.** Two opcodes are registered with no sender (`0xb302`, `0xb303`) and one
   sender has no registered answer if `0xb306` were ever used — the description family is probably larger than the four
   operations this UI exposes.
5. **Record contents.** Only the offsets listed for the 518-byte `0xb400` record are used by this export. The full
   layout is the peer's shared user struct (see the `0x7401` row), which the console side
   reads consistently at `+4/+0xa4/+0xf4/+0x174/+0x1f4/+0x1f5` and the clipboard exporter at `+0` (a `%d` "Serial").
6. **`0x3306`'s sender.** It is registered in the description window's table but is an SMC framework opcode (the same
   value appears in the console's own message list); the body is empty, so it is a plain "reload" notification.
7. **`DAT_10084dd8`.** The third object taken from the net interface is never used by any of the send sites
   above; its purpose (probably the multi-part/console channel) is not established here.
