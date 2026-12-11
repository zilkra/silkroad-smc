# ConcurrentUserLog.dll — message inventory

Source: `ConcurrentUserLog.dll` (Ghidra 12.1.2 export of the retail
`SMPlugins\ConcurrentUserLog.dll`). Every line number below was read in that export.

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
`unaff_EBX[0xb431] = (int)FUN_100016d0`, i.e. **opcode `0xb412` → `FUN_100016d0`**.

| Direction | Opcode | Name (descriptive) | Body layout (field: type, in order) | Export function + line | Confidence |
|---|---|---|---|---|---|
| send | `0x7412` | get concurrent-user log | `period: 1–2 bytes` (period combo; appends), `shardIndex: u8` (shard combo, `&uStack_69`), `beginTime: [u16 len]bytes`, `endTime: [u16 len]bytes` | `FUN_10001510` @ ConcurrentUserLog.dll FUN_10006090 (send call) | CAPTURE_GATED — the width of the first field is not shown by the export: the source of the append is a stack slot the decompiler resolved to `&local_5c`, which holds `param_1`, while the two combo indices are visibly collected as `uVar2 & 0xffff` and a single byte via `CONCAT13((char)uVar3, …)`; the two strings are unambiguously `[u16 len][chars]` because they go through `FUN_10006090` |
| recv | `0xb412` | concurrent-user log result | `header: u16`; **if `header == 0`** a per-shard block follows: `u8 more` and while `more != 0`: `record[0x26]` + `u8 more`; **then always** a per-period block: `u8 more` and while `more != 0`: `record[0x26]` + `u8 more`. Nothing else is read per row. | handler `FUN_100016d0` @ ConcurrentUserLog.dll FUN_10014c10 | HIGH on the block structure, the `u8` loop flags and the 0x26-byte row (every read is an explicit `FUN_10014c10(&x, 1|2|0x26)`); CAPTURE_GATED on the *interpretation* of the 38 bytes and on the meaning of `header` |
| — | — | the 38-byte record | opaque 38 bytes. `FUN_10005ef0` only FORMATS `"%d-%02d-%02d %02d:%02d:%02d"` text; it reads nothing from the packet. The formatting arguments (and the `%d` user-count column) are varargs pushes the export does not show, so the begin/end date-times and the user count cannot be placed inside the 38 bytes. The decode copies eight 4-byte fields and uses three 2-byte fields, but this is only the record's use as a map key. | `FUN_100016d0` @ ConcurrentUserLog.dll FUN_10005ef0 | CAPTURE_GATED: SmcConsole exposes the raw 38 bytes per row (hex) and does not interpret them |

Earlier revisions of this document and of the codec modelled each row as record + 16-byte date-time(s) +
`u32` count. That was wrong: no read of those extra bytes exists in the handler.

## Request → answer pairing and result codes

| Request | Answer | Notes |
|---|---|---|
| `0x7412` | `0xb412` | one request / one answer; `0x7412 + 0x4000 = 0xb412` and `0xb412` is the only registered handler |

The handler checks **no result/error code at all**. `FUN_100016d0` starts by emptying the list view
(`0x1009` LVM_DELETEALLITEMS, `0x101c` LVM_DELETEITEM in the loop), then reads the body
straight into rows; there is no error branch, no message box and no status string anywhere in it. The only "counts" it honours are the `u8` continuation flags described above, so a
failure is expressed by the server sending an empty log rather than by a result byte.

## Live check on the retail test server (2026-12-11)

Label: accepted by retail server (our `0x7412` request, retail GlobalManager on the test server).


| Request | Answer | Finding |
|---|---|---|
| period 0, shard 0, a full year | `0xb412`, 683283 bytes in 168 massive chunks | header `0`, then the per-shard block (17520 rows of 38 bytes) and **nothing after it**: the answer ends with the per-shard `more = 0` byte. There is no per-period flag. `ParseGetConcurrentUserLog` used to fail this with "truncated per-period flag"; it now reads a missing per-period block as empty when the header is 0. |
| period 1, 2, 3, shard 0 or 1 or 3 | `0xb412` | header echoes the period (1, 2, 3), no per-shard block, then the per-period flag. This also supports a `u16` period in the request (open question 1): a `u8` period would have shifted the shard byte into the header. |

## Open questions

1. **First send field.** (Live check: the answers fit a `u16` period, see above.) `FUN_10001510` collects two combo indices (`uVar2 & 0xffff`, one byte)
   but appends a stack slot (`&local_5c`) whose width the export does not show. Whether the
   period is sent as `u8` or `u16` — and whether the appended slot is the period at all — needs a capture
   or a better decompile of `FUN_10005060`'s `EDI` at that call site.
2. **`header` u16 semantics**. The whole first block is skipped when it is non-zero
   (`if ((short)local_ec == 0)`), which is consistent with "0 = grouped per-shard data present"
   but the export never compares it to anything else, so the encoding (flag? count? mode?) is not fixed.
3. **Record field meaning.** The 38 bytes are decoded as eight `u32` + three `u16`
   but the plugin only ever uses the record as a map key (a serialised "shard+period" identity, compared by
   `FUN_10004fb0`) and the trailing date-time fields are formatted from values the export
   does not attribute. Mapping each field to a column is not possible from this export.
4. **Where the date-times and the user count live inside the record.** `FUN_10005fe0("%d-%02d-%02d %02d:%02d:%02d")`
    consumes six arguments that are not shown in the export (`FUN_10005ef0` has no parameters),
   and the same holds for the `%d` user-count column. They are derived from the 38-byte record, not
   read separately. Needs a capture.
5. **No second message.** Only one send site and one handler exist in this DLL, so the two messages
   listed for this plugin are exactly this request/answer pair; there is no startup
   "get list" message — the shard list it fills the combo from comes from the console's own server-list
   object (`(**(code **)(*DAT_10081c8c + 0x40))()`), not from the wire.
