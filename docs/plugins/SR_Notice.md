# SR_Notice.dll — message inventory

Source: `SR_Notice.dll` (Ghidra 12.1.2 export of the retail
`SMPlugins\SR_Notice.dll`). Every line number below was read in that export. The DLL is 276 KB, of which the
plugin itself is a very small part — the export is mostly statically linked MFC/CRT (`"invalid list<T> subscript"`,
`std::invalid_argument::vftable`,...), so almost all of the file is framework noise.

Framework facts used here: entry point `CreatePlugin(sPluginCreateInfo *)` @ SR_Notice.dll stores the
plugin's `ISMNet` (`DAT_100410c4 = *(int **)(param_1 + 4)`), the console-side interface
(`DAT_100410c0`), and the plugin object is a `CSR_Notice` (`_DAT_100410d8 = CSR_Notice::vftable`) whose
`CMainWindow` sub-object starts at `+4` (passes `&DAT_100410dc`, `*param_1 = CMainWindow::vftable`,
and the message entry point gets the same base: `FUN_100011e0((int)this + 4, msg)`).
`(**(code **)(*DAT_100410c4 + 8))(opcode)` allocates a message and `+0x10` sends it.
A message keeps its opcode at `+0x1050`, the write cursor at `+0x103e`, the capacity at `+0x104c`, the body at
`+0x1034` and a length word at `+0x1054`; the read cursor is at `+0x103c` and the "this is a multi-part answer" flag
at `+0x1048`. `FUN_10001c60(ptr)` is the write helper — it `_memcpy`s `DI` bytes (`DI` is the width register, 2 at both send sites) — and `FUN_100030a0()` is the string writer
(`[u16 len][bytes]`).

## What the plugin is

SR_Notice is the **in-game notice sender**: a small window with a notice text box and a shard picker (the picker is
seeded with the literal `"All"` plus one entry per known server) and one send button. Pressing it
takes the text from the edit control, validates it (`"please type notice text"`, `"please select
shard"`, `"notice is too long : 200 byte limit"`) and relays a short notice message to each selected
shard's startup server, which must be in service mode 5 (= operating) — otherwise it refuses with `"shard startup
server is not ^2operating"` or `"invalid shard (there is no startup server)"`. It
then reports per shard `"successfully sent notice [%s] : %s"` or `"failed to send notice [%s]"`.
The message text is capped at 200 bytes, matching the `"notice is too long : 200 byte limit"` guard. Choosing
`"All"` (`puVar1 == (undefined4 *)0x1`) loops over every shard and sends one message per shard;
choosing one shard sends exactly one.

## Messages

| Direction | Opcode | Name (descriptive) | Body layout (field: type, in order) | Export function + line | Confidence |
|---|---|---|---|---|---|
| send | `0x7203` | relay envelope → one shard's startup server, wrapping inner request `0x4004` | `targetBodyId: u16` (from the server record at `+0x226`,), `innerOpcode: u16 = 0x4004` (writes the literal, appended; appends the same value from a stack slot), `noticeTextLen: u16`, `noticeText: bytes` (/ → `FUN_100030a0`, len written, bytes) | `FUN_10001230` @ SR_Notice.dll FUN_100030a0 — both send sites and | HIGH on the envelope, the `0x4004` literal and the string framing (all widths are explicit memcpy widths / literal stores); CAPTURE_GATED on the meaning of `targetBodyId` (the export only proves it is read from the same `+0x226` field it passes to the server-lookup call `(**(code **)(*DAT_100410c0 + 0xc))(...)`) and on whether the text is sent raw or after any transformation (the pointer is passed in a register) |
| recv | `0x8004` | send-notice result for one shard | `result: u8` (width 1), `shardBodyId: u16` (width 2 — the same value is then handed to the console-side `(**(code **)(*DAT_100410c0 + 0x24))(...)`); **when `result == 1`** then `text: [u16 len][chars]` read by `FUN_10002aa0` (body : u16 length, a length longer than the remaining bytes is clamped, a zero length takes the empty branch) and printed as the second `%s` of `"successfully sent notice [%s] : %s"`. On any other result no text is read. Bytes after the read fields are never examined | handler `FUN_10001570` @ SR_Notice.dll FUN_10001b10, registered at index `0x8023` → opcode `0x8004` | HIGH on result + shard id widths and on the `[u16 len][chars]` success tail (the earlier revision of this document missed it, so a success answer was rejected as having trailing bytes); HIGH on both widths (explicit `+1` / `+2` cursor advances and, and the multi-part read helpers `FUN_10001b10` / `FUN_10001bc0` read exactly 1 and 2 bytes) |

Only these two message sites exist in the export: `DAT_100410c4` is used at four lines only (allocate/send, twice) and the per-opcode table gets exactly one non-zero entry. There is no
multi-part send (`0x600d`) builder and no message-manager path (`+0x48`/`+0x4c`/`+0x50`) in this DLL — the two `+0x48`
hits and are unrelated (a list end marker and an MFC `_free`).

## Handler table and request → answer pairing

The table is cleared (`_memset(param_1 + 0x1f, 0, 0x3fffc)`, i.e. bytes `0x7c..0x40078`) and dispatched in
`FUN_100011e0` : `handler = *(code**)(param_1 + 0x7c + *(ushort*)(msg + 0x1050) * 4)` for a single message
 and `*(code**)(param_1 + 0x7c + *(ushort*)(msg + 0x1e) * 4)` for a multi-part answer (the inner
opcode of a `0x600d` sits at `+0x1e`). The base is therefore **0**: `opcode = tableIndex` directly, no offset word.
`param_1[0x8023] = FUN_10001570` is byte offset `0x2008c`, i.e. opcode `(0x2008c - 0x7c) / 4 = 0x8004`.

| Request | Answer | Notes |
|---|---|---|
| `0x7203` → inner `0x4004` | `0x8004` | the only registered handler; `0x4004 + 0x4000 = 0x8004`, and the handler reads the result byte + shard id, then on result 1 the echoed notice text `[u16 len][chars]` |

Result codes the export fixes:

* `0x8004` byte 1 = `result`, compared only against `1`: `1` → `"successfully sent notice [%s] : %s"` (the second `%s` is the notice text), anything else → `"failed to send notice [%s]"`. No other numeric
  result values are decoded anywhere in the export.
* The failure texts that are *not* wire results (they are local refusals before sending): `"please type notice
  text"`, `"please select shard"`, `"notice is too long : 200 byte limit"`, `"invalid shard
  (there is no startup server)"`, `"shard startup server is not ^2operating"`. The last two
  come from the plugin's own server list: the shard record must exist (`+0x226` body id resolvable) and its
  state field at `+0x10` must equal `5`.

## Live check on the retail test server (2026-12-11)

Label: accepted by retail server.

| Request | Answer | Finding |
|---|---|---|
| `0x7203` -> body 7, inner `0x4004`, `[u16 len]"T20_LIVE_CHECK notice"` | `0xb203 {01, 0x8004, 01, 03 00, [u16 len]text}` | The shard answers `0x8004` with result 1, **shard id `3`** (not the relay body id 7) and the notice text echoed. Open question 1 is settled for this field: the u16 in `0x8004` is the shard id. `smc` used to drop the answer because it compared that u16 with the body id it had sent; it now takes the first `0x8004`. |


## Open questions

1. **`targetBodyId` vs. startup server.** The value written into the envelope is the shard record's `+0x226` word
    — the same word passed to the console's server-lookup call. Whether the GM routes it as a
   ServerBody id or a ServerCord id is not decidable from this DLL (it is the console framework object
   `DAT_100410c0` that owns the list).
2. **The `0x4004` literal.** The second send site appends the inner opcode from a stack slot
   (`&stack0xffffffac`) instead of a literal; the first site proves the value is `0x4004`, and the single
   registered answer `0x8004` confirms it, but the export does not show the stack slot being assigned.
3. **Text encoding/length semantics.** `FUN_100030a0` takes the length from `lstrlenA` and clamps it to the
   remaining capacity, so the length is a byte count and the payload is ANSI; whether the 200-byte UI
   limit is enforced again on the wire is not shown.
4. **No notice "type"/duration fields.** The retail in-game notice in other SMC plugins carries more than text; this
   plugin sends the text only. Either the shard-side handler prints it verbatim or the extra fields are added
   server-side — the export has nothing else to send.
5. **Who calls `FUN_10001230`.** Nothing in the export references it (the button handler is reached through the MFC
   message map), so the exact UI event that triggers the send is inferred from the strings, not from a call site.

## Text encoding (live run 2026-12-12)

The servers pass the notice bytes on unchanged and echo them in `0x8004`. The game client turns them into text with the
code page of the player's Windows (`MultiByteToWideChar(CP_ACP)`, `Sro_Client` `FUN_00877810` case 7 through `FUN_004fc700`), not
as UTF-8. Non-English notices must therefore be sent in the code page the players use (for example 1254 or 1256). No
player was online in this run, so the display itself was not seen.
