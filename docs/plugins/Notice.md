# Notice.dll — message inventory

Source: `Notice.dll` (Ghidra 12.1.2 export of the retail
`SMPlugins\Notice.dll`). 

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

| Direction | Opcode | Name (descriptive) | Body layout (field: type, in order) | Function | Confidence |
|---|---|---|---|---|---|
| send | `0x7207` | add notice article | `contentId: u8` (the content id of the selected item, `Notice.dll 0x100022ab`, `mov edi, 1`), `subject: [u16 len]bytes` (at most 80 bytes), `text: [u16 len]bytes` (at most 1024 bytes) | `FUN_10002170` | HIGH |
| send | `0x7209` | edit notice article | `id: u32` (`0x100020bb`, `mov edi, 4`), `subject: [u16 len]bytes`, `text: [u16 len]bytes` (same limits as add) | `FUN_10001f80` | HIGH |
| send | `0x7208` | delete notice article | `id: u32` (`0x10001d95`, `mov edi, 4`; the first column of the selected row) | `FUN_10001bc0` | HIGH |
| recv | `0xb206` | notice article list | `result: u8` (`2` = `"query article failed..."`), then `more: u8` and while `more != 0`: `id: u32`, `contentId: u8`, `subject: [u16 len]bytes`, `text: [u16 len]bytes`, `editDate: 16 bytes` (an ODBC timestamp: i16 year, u16 month, day, hour, minute, second, u32 fraction), then `more: u8`. The GlobalManager keeps the subject in an 80-byte and the text in a 1024-byte buffer, so a subject or text at the limit comes back one character shorter | handler `FUN_10001420` | HIGH on the order and every width; the byte after the id is the content id (the second column of the `_Notice` table) |
| recv | `0xb207` | add result (answer to `0x7207`) | `result: u8`, 1 = success ("add article success", then the list is requested again), anything else = failure | handler at `0x10001730` | HIGH |
| recv | `0xb208` | delete result (answer to `0x7208`) | `result: u8`, 1 = success, anything else = failure | handler at `0x10001870` | HIGH |
| recv | `0xb209` | edit result (answer to `0x7209`) | `result: u8`, 1 = success, anything else = failure | handler at `0x10001950` | HIGH |

## Request → answer pairing and result codes

| Request | Answer | Notes |
|---|---|---|
| `0x7207` | `0xb207` | handler registered at Notice.dll |
| `0x7209` | `0xb209` | edit; the verbs also accept `0xb208` |
| `0x7208` | `0xb208` | delete; the verbs also accept `0xb209` |
| `0x7206` `{u8 content id}` | `0xb206` | sent by the plugin from its refresh (`0x100013d3`) and again after every successful write (`0x100017ad`, `0x100018ed`, `0x100019cd`) |

Result codes: the list answer has `2` = failed (`"query article failed..."`). Each write answer is one byte: `1` is success
(`"add article success"`, `"delete article success"`, `"edit article success"`, followed by a new `0x7206`), anything else is
logged as a failure. The `notice` write verbs exit 0 only for 1; any other result, or an empty answer, is printed as failed and exits 1.

## Live check on the retail test server (2026-12-11)

Label: accepted by retail server (retail GlobalManager on the test server, `_Notice` row diff before and after).


| Request (as sent) | Answer | Finding |
|---|---|---|
| `0x7206` with an empty body | the GlobalManager closed the session | The request needs a body. The retail reader (GlobalManager.exe `sub_449a20`) takes **one byte, the ContentID**. Fixed: `BuildListNotices(content_id)`. |
| `0x7206 {00}` | `0xb206 {01, 00}` | Accepted. An empty `_Notice` lists as result 1, no rows. |
| `0x7207 {00, "subject", "body"}` | `0xb207 {01}` | Accepted; `_Notice` gained one row (ContentID 0, Subject and Article as sent). The first field of add is the **one-byte ContentID** (`sub_449a90`), not a u32 article id. Fixed: `BuildAddNotice(content_id,...)`. Open question 2 is settled. |
| `0x7209 {u32 id, subject, body}` | `0xb209 {01}` | Accepted. Edit keeps the u32 article id. |
| `0x7208 {u32 id}` | `0xb208 {01}` | Accepted; the row was gone afterwards. Delete keeps the u32 article id. |

Pairing settled: add -> `0xb207`, edit -> `0xb209`, delete -> `0xb208`, each with the single body byte `01`.
The write answers carry exactly one byte; the retail handlers compare it with 1.


## Open questions

None for the layouts. The list rows were not seen live (the test table has no rows); their layout is from the handler and the
GlobalManager writer.

## Answer opcodes and text bytes (live run 2026-12-12)

- Edit (`0x7209`) is answered with `0xb209` and delete (`0x7208`) with `0xb208`. This settles the pairing (accepted by retail server).
- The server stores and lists the subject and the text byte for byte. UTF-8, cp1252, cp1254 and cp1256 bytes all came back unchanged.
