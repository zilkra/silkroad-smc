# Notice.dll — message inventory

Source: `Notice.dll` (Ghidra 12.1.2 export of the retail
`SMPlugins\Notice.dll`). Every line number below was read in that export.

Framework facts used here: `(**(code **)(*netptr + 8))(opcode)` allocates a message and
`+0x10` sends it (`netptr` = `DAT_1007dc90`), the opcode lives at `+0x1050`, the write cursor/limit at
`+0x103e`/`+0x104c`, the read cursor at `+0x103c`, the body at `+0x1034`. In this DLL
`FUN_100027d0(ptr)` is the raw append (body at Notice.dll FUN_100027d0, memcpy, width = the call
site's `unaff_DI`) and `FUN_10003610()` appends `[u16 length][bytes]` (body, length computed
with `lstrlenA`, length appended, characters). On the read side
`FUN_100129c0(dest,n)` reads n bytes (defined) and `FUN_10003720()` reads one
`[u16 length][bytes]` string into a `std::string` (body, length read as 2 bytes).
Handlers are registered in the `CMainWindow` table (`_memset(param_1 + 0x1f, 0, 0x3fffc)` at
Notice.dll, dispatched as `*(code**)(param_1 + 0x7c + opcode*4)` and for
multi-part messages using `+0x1e`), so **`opcode = tableIndex - 0x1f`**.

## What the plugin is

Notice is the **launcher-notice article editor**: it lists the notice articles the game launcher shows,
and adds / edits / deletes them. The UI is a list view (columns `"Subject"` and `"EditDate"`, rows
formatted `"[%d] %s"`) with a subject edit box and a multi-line article box; the context menu items are
built as `"Add"`, `"Edit %s"`, `"Delete %s"` (Notice.dll), deletion asks
`"are you sure?"`, and the two length limits are `"subject text length must be under 80 bytes"`
 and `"article text length must be under 1024 bytes"`. The window title is `"Notice"`.
It is a DB front-end: three small write requests and one list answer.

## Messages

| Direction | Opcode | Name (descriptive) | Body layout (field: type, in order) | Export function + line | Confidence |
|---|---|---|---|---|---|
| send | `0x7207` | add notice article | `contentId: 1 byte` (live check; the old reading "id: 4 bytes" (raw append of the dword at object+0x40088 — add uses +0x40088, edit/delete +0x4008c, i.e. `param_1 + 0x10022`) is superseded), `subject: [u16 len]bytes`, `text: [u16 len]bytes` | `FUN_10002170` @ Notice.dll FUN_10003610 (send) | HIGH on field order and on the two strings (both go through `FUN_10003610`); CAPTURE_GATED on the first field's width (raw append, `unaff_DI` not shown) — the *slot* is 4 bytes wide (`param_1 + 0x10022` on an `int *`) but the append width is not fixed by the export |
| send | `0x7209` | edit notice article | `id: 4 bytes` (raw append of the dword at object+0x4008c, i.e. `param_1 + 0x10023`), `subject: [u16 len]bytes`, `text: [u16 len]bytes` | `FUN_10001f80` @ Notice.dll FUN_10001f80 (send) | HIGH on order + strings; CAPTURE_GATED on the id width, same reason |
| send | `0x7208` | delete notice article | `id: 4 bytes` (raw append of the dword at object+0x4008c) | `FUN_10001bc0` @ Notice.dll FUN_10001bc0 (send) | CAPTURE_GATED — only the id is sent, and its width again is a raw append |
| recv | `0xb206` | notice article list | `result: u8` (`2` = `"query article failed..."`), then `more: u8` and while `more != 0`: `id: u32` (4 bytes into node+0), `flag: u8` (1 byte into node+4), `subject: [u16 len]bytes`, `text: [u16 len]bytes`, `editDate: 16 bytes` (`FUN_100129c0(node+0x40,0x10)`; this is the list's "EditDate" column, header, cell), then `more: u8`. Success is logged as `"query article success : %d"` | handler `FUN_10001420` @ Notice.dll FUN_100129c0 | HIGH on the field order and on every width (4/1/string/string/0x10/1 are all literal `FUN_100129c0` sizes); CAPTURE_GATED on the meaning of `flag` and of the 16-byte EditDate layout |
| recv | `0xb207` | add result (answer to `0x7207`) | not decompiled | handler `&LAB_10001730` @ Notice.dll LAB_10001730 | CAPTURE_GATED |
| recv | `0xb208` | answer to delete `0x7208` by 7xxx->bxxx (CAPTURE_GATED) | not decompiled | handler `&LAB_10001870` @ Notice.dll LAB_10001870 | CAPTURE_GATED |
| recv | `0xb209` | answer to edit `0x7209` by 7xxx->bxxx (CAPTURE_GATED) | not decompiled | handler `&LAB_10001950` @ Notice.dll LAB_10001950 | CAPTURE_GATED |

## Request → answer pairing and result codes

| Request | Answer | Notes |
|---|---|---|
| `0x7207` | `0xb207` | handler registered at Notice.dll |
| `0x7209` | `0xb209` (CAPTURE_GATED; `0xb208` also accepted) | by the 7xxx->bxxx rule edit 0x7209 -> 0xb209; the export registers `0xb208` -> label and `0xb209` -> label with no bodies, so the pairing is not fixed |
| `0x7208` | `0xb208` (CAPTURE_GATED; `0xb209` also accepted) | by the 7xxx->bxxx rule delete 0x7208 -> 0xb208 (earlier revisions had edit/delete swapped); smc waits for either |
| (`0x7206` — not found in this export) | `0xb206` | the list answer has a handler but no send with `0x7206` exists in this DLL, so the list request is issued from outside it (open question) |

Result codes: only the list answer has a decoded result byte — `2` means the article query failed
(`"query article failed..."`) and any other value falls into the row loop. The three write
answers (`0xb207`/`0xb208`/`0xb209`) are `LAB_` bodies that this export never decompiled, and the DLL
contains no other error/success string for them, so no write result code can be quoted. The only other
strings in the DLL are the two length limits, the confirmation text and the column
titles.

## Live check on the retail test server (2026-12-11)

Label: accepted by retail server (retail GlobalManager on the test server, `_Notice` row diff before and after).


| Request (as sent) | Answer | Finding |
|---|---|---|
| `0x7206` with an empty body | the GlobalManager closed the session | The request needs a body. The retail reader (GlobalManager.exe.bn.c `sub_449a20`) takes **one byte, the ContentID**. Fixed: `BuildListNotices(content_id)`. |
| `0x7206 {00}` | `0xb206 {01, 00}` | Accepted. An empty `_Notice` lists as result 1, no rows. |
| `0x7207 {00, "subject", "body"}` | `0xb207 {01}` | Accepted; `_Notice` gained one row (ContentID 0, Subject and Article as sent). The first field of add is the **one-byte ContentID** (`sub_449a90`), not a u32 article id. Fixed: `BuildAddNotice(content_id,...)`. Open question 2 is settled. |
| `0x7209 {u32 id, subject, body}` | `0xb209 {01}` | Accepted. Edit keeps the u32 article id. |
| `0x7208 {u32 id}` | `0xb208 {01}` | Accepted; the row was gone afterwards. Delete keeps the u32 article id. |

Pairing settled: add -> `0xb207`, edit -> `0xb209`, delete -> `0xb208`, each with the single body byte `01`.
The write answers carry exactly one byte (the "assumed layout" note above is now observed, not assumed).
Still CAPTURE_GATED: the meaning of `flag` and of the 16-byte EditDate in list rows (the test table has no rows).


## Open questions

1. **Who sends the list request?** RESOLVED by the live check: the request is `0x7206 {u8 ContentID}`. `0xb206` has a handler and populates the list, but the DLL contains no
   `0x7206` alloc/send. The tab is therefore refreshed by something outside this DLL (the console's
   tab-activation path, or another plugin). The request opcode `0x7206` is inferred from
   `0xb206 - 0x4000`, not observed.
2. **First field width of the three write requests.** RESOLVED by the live check: add sends a one-byte ContentID; edit and delete send the u32 article id. All three originate in one raw append
   (`FUN_100027d0`) whose `mov di` the export does not show. The slots are dwords
   (`+0x40088` for add, `+0x4008c` for edit and delete), so 4 bytes is likely but unproven.
3. **`+0x40088` is never written.** Only `+0x4008c` is (Notice.dll, from the selected list
   row's first column). So the *add* request carries a field that is presumably 0 while *edit*/*delete*
   carry the selected article id — if the add message is really `{id, subject, text}` then "id" may
   actually be a category/parent field.
4. **`0xb206` row fields.** `flag` (1 byte) and the 16-byte blob at node+0x40 are read but the
   export never uses them; the 16 bytes could be a date string or a writer name.
5. **Write answers.** `0xb207`/`0xb208`/`0xb209` bodies are unknown; whether the plugin re-queries the
   list after a successful write (the usual SMC pattern) cannot be confirmed because the handler bodies
   were not decompiled.


Parser policy (fix round 1): retail reads only what each handler consumes, so smc accepts trailing
bytes after the list and after every answer. The three write-answer bodies are not in the export; the parser
accepts any body, reports `body[0]` as the result when there is one and says so ("assumed layout"). That is
a convenience, not retail behaviour.

## Answer opcodes and text bytes (live run 2026-12-12)

- Edit (`0x7209`) is answered with `0xb209` and delete (`0x7208`) with `0xb208`. This settles the pairing (accepted by retail server).
- The server stores and lists the subject and the text byte for byte. UTF-8, cp1252, cp1254 and cp1256 bytes all came back unchanged.
