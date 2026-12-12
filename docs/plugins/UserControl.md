# UserControl.dll — message inventory

Source: `UserControl.dll` (Ghidra export of the retail `SMPlugins\UserControl.dll`).
Every line number below was read in that export.

Framework facts used here:

* `CreatePlugin` @ UserControl.dll stores the plugin's `ISMNet` (`DAT_10081dd0 = *(int **)(param_1 + 4)`),
  the console-side object (`DAT_10081dcc`) and a third object derived from the net interface
  (`DAT_10081dd8 = (**(code **)(*DAT_10081dd0 + 0x2c))()`).
* Handler table: cleared with `_memset(param_1 + 0x1c, 0, 0x3fffc)` and dispatched at
  `param_1 + 0x70 + opcode*4` (with the multi-part branch reading the inner opcode at `msg + 0x1e`), so
  **`opcode = tableIndex - 0x1c`**. Two slots are filled: `param_1[0xb21c]` → `0xB200` and `param_1[0xb21d]`
   → `0xB201`.
* Read helper: `FUN_100147b0(dest, n)` — read `n` bytes, spanning `0x600d` parts (called with explicit
  sizes 1/2/4/0x10/0x3c and switching to the next part through `FUN_10017970` when the current one is exhausted). The `0x600d` part machinery is `FUN_10014a50` (take a part through
  `DAT_10081dd8 + 0x48`, stamp opcode `0x600d` at `+0x1050`) and `FUN_10014710` (append
  `param_2` bytes, taking a new part when the current one is full).

## What the plugin is

UserControl is the **"logged-in users" viewer with a single ban action**: a list of the characters currently connected
to one shard, filled from the server, with a search box (`"Query"`), a `"Ban!!"` button and a column set
`"UserID"`, `"UserGrade"`, `"LoginTime"`, `"Shard"`, `"Content"`, `"Index[jid]"` plus the tariff classes
`"charged"`, `"gratis (free)"`, `"official"`, `"franchised (pcbang)"`, `"unknown T_T"`. The window class is
`"UserControl"`; the status texts are `"^4%d users found"`, `"successfully user banned !!"`,
`"content user ban failed : ^2cannot find user"` and `"content user ban failed : ^2relay failed"`.
**Correction 2026-12-12.** Earlier revisions of this note said the plugin is receive-only and never builds `0x7200`/`0x7201`.
That was wrong: the decompile drops the alloc argument, but the DLL image has the opcodes as `push` immediates:
`push 0x7200` at `0x10001fe5` (query button) and `push 0x7201` at `0x1000216d` (ban button), each followed by the
same string append (`0x100041b0`: `lstrlenA`, then `[u16 len][bytes]`) and the send (`vtbl+0x10`). The text comes from the
edit control (`0x170`), must be 1..0x80 bytes (`cmp eax, 0x80` at `0x10001fb3` / `0x1000210b`) and the ban asks a yes/no
message box first (IDYES at `0x1000215c`). A third handler is registered too: `param_1[0xb439]` = opcode `0xB41D`, a bare
`ret 8` at `0x100013f0` (the message is consumed and ignored).

## Messages

Direction `recv` = opcode registered in the window's handler table.

| Direction | Opcode | Name | Body | Evidence | Confidence |
|---|---|---|---|---|---|
| send | `0x7200` | online user query | `[u16 len][text]`, text 1..0x80 bytes; the GlobalManager treats exactly `*` as every user, else a wildcard on the name | image `0x10001fe5`; GM `sub_446250` | HIGH (accepted by retail server 2026-12-12: answered `0xB200`, page result 1) |
| send | `0x7201` | ban a logged-in user | `[u16 len][account name]`, 1..0x80 bytes | image `0x1000216d`; GM `sub_446370` | HIGH on layout (accepted by retail server for an offline name: `0xB201 {02 01}`); a kick of a live session was NOT run (see report) |
| recv | `0xB41D` | ignored | not read | `:2758`, `ret 8` at `0x100013f0` | HIGH |

| Direction | Opcode | Name (descriptive) | Body layout (field: type, in order) | Export function + line | Confidence |
|---|---|---|---|---|---|
| recv | `0xB200` | logged-in user list page | `result: u8` (`1` = a page follows, anything else → one more byte is read and the handler returns); then `more: u8` and per row: `accountId: u32`, `charId: u32`, `byte at +0x28`, `text: [u16 len]bytes` (`FUN_10003cb0` reads a u16 length and that many bytes / into the row's `std::string` at `+0xc`, whose buffer/length/capacity the row allocation initialises //), `byte at +0x24`, `u16 at +0x26`, `16 bytes (client IP string)` at `+0x2a`, `more: u8`; the row buffer itself is `0x3c` bytes, log `"^4%d users found"` | handler: the table slot `0xb21c` points at `&LAB_100013d0`; the parser that matches it is `FUN_100022b0` | HIGH on the widths and on the field order (every size is a literal argument of `FUN_100147b0`, the string's length is read by `FUN_10003cb0`); CAPTURE_GATED on the meaning of the three small fields (the export stores them into row slots `+0x24`, `+0x26`, `+0x28` without naming them) and on the table→function binding (see open question 1) |
| recv | `0xB201` | ban result | `result: u8`; `result == 2` → `reason: u8` with `1` = `"content user ban failed : ^2cannot find user"` and `2` = `"content user ban failed : ^2relay failed"`; any other result prints `"successfully user banned !!"` | handler: the table slot `0xb21d` points at `&LAB_100013e0`; the parser that matches it is `FUN_10002550` | HIGH on the result/reason bytes and the two reason values; CAPTURE_GATED on the table→function binding (open question 1) |

## Request → answer pairing and result codes

| Answer | Pairs with | Notes |
|---|---|---|
| `0xB200` | `0x7200` | the push at image `0x10001fe5` |
| `0xB201` | `0x7201` | the push at image `0x1000216d` |

Result / error codes the export does fix:

* `0xB200`: the first byte must be `1` for the body to be parsed; anything else consumes one further byte
  and returns without touching the list — the meaning of that extra byte is not decoded here.
* `0xB201`: `2` = failure with a reason byte, `1` = `"cannot find user"`, `2` = `"relay failed"` —
  i.e. the ban reaches the shard through the division manager's relay path; every other result byte is reported as
  `"successfully user banned !!"`.
* `"^4%d users found"` is a local count, not a wire code.

## Open questions

1. **Table entry → function binding.** RESOLVED by the image: `LAB_100013d0` = `add ecx, 0x400fc; jmp 0x100022b0` (FUN_100022b0), `LAB_100013e0` calls `0x10002550` (FUN_10002550). Original text: Both table slots hold `&LAB_100013d0`/`&LAB_100013e0`, which this
   export never decompiled, while `FUN_100022b0` and `FUN_10002550` are fully decompiled parsers with
   no caller. Their bodies match the two registered families exactly (a list page and a ban result), so the binding is
   made by content, not by a shown pointer.
2. **Who sends the ban request.** RESOLVED: this DLL, image `0x1000216d`. Original text: Nothing in this DLL allocates an outgoing application message. The ban confirmation
   text `"content user ban failed : ^2relay failed"` shows the request travels the relay path
   (`0x7203`→shard), but the builder is not in this export — either it lives in the undecompiled `LAB_` handlers or the
   request is issued by the console host (`SMC.exe`) on the plugin's behalf. A capture of one `"Ban!!"` click settles it.
3. **The `0x3c`-byte row buffer vs the fields read.** The parser allocates 60 bytes but only fills 32 + the
   string's length from the wire (4+4+1 + 2+len + 1+2+16); the remaining slots are local state, so the wire row is
   `31 + len` bytes plus the trailing flag. **Correction:** an earlier revision said "28 bytes
   (4+4+1+1+2+16)" — it missed the `[u16 len]bytes` string that `FUN_10003cb0` reads (see the body layout).
4. **The two small row fields.** `+0x24` and `+0x28` are single bytes and `+0x26` is a `u16`; the UI hints that one is
   the user grade and one the tariff class, but the export does not map them to the column labels.
5. **No window-side search request.** The `"Query"` button is created but no request for it is built here, so a
   search must reuse `0xB200`'s push (i.e. the server pushes a filtered page) or be host-side.
6. **`DAT_10081dd8`.** Taken from slot `+0x2c` of the net interface and used only for the multi-part read path; its full slot set was not enumerated.
