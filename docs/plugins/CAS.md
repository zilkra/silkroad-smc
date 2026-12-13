# CAS.dll — message inventory

Source: `CAS.dll` (Ghidra 12.1.2 export of the retail `SMPlugins\CAS.dll`).
Framework facts used: a message object carries the opcode at
`+0x1050`, the write cursor/length at `+0x103e`/`+0x104c`, the read cursor/length at `+0x103c`/`+0x103e`
and the body buffer at `+0x1034`; `(**(code **)(*netptr + 8))(opcode)` allocates a message,
`(**(code **)(*netptr + 0x10))(msg)` sends it (`netptr` = `DAT_10092db8`, set from the plugin's `ISMNet`); `CMassiveMsg` (`FUN_1001c390` alloc / `FUN_1001c790(opcode)` / `FUN_1001c3e0(ptr,len)` append
`FUN_1001c600(msg,session)` send) is the multi-part (`0x600d`) path used for long answers.

## What the plugin is

CAS is the **Customer Assistance Service / "GM Call" console**: a queue of player GM calls (`GMCall`) that an
operator searches, takes charge of, processes, answers and chats about. The UI strings in the DLL show the whole
workflow — waiting list and search (`"Select Category plz"`, `"Select Shard plz"`,
`"Too long query string!"`, `"CAS Search result received"`, `"Search Previous"`), the call categories
(`"UnableToMove"`, `"Bad-Mannered"`, `"Advertising"`, `"Account-Related"`, `"Bug"`, `"Bot/Hack Program"`,
`"Others"`), call state (`"^2Issued^0"`, `"^1Processing^0"`, `"^4Completed^0"`, `"^8UnableToProcess^0"`), the
operator actions (`"Take Charge Of This Item"`, `"Process This Item"`, `"Set UnableToProcess"`,
`"Move To Wait List"`, `"Set Completed"`), the live chat session with the reporting player (`"GMCall Session"`,
`"(%s) %s: %s\r\n"`, `"Chatting Message must be smaller than 100 Bytes"`) and the statistics tab
(`"CAS_Statistics"`, `"By Hour/By Shard/By Category/By GM/By GM Process"`, `"%d statistics data received"`).
It is a shard-side DB front-end: every request is a `0x7203` relay to a shard server or a `0x74xx` request to
the division manager, and the answer comes back as `0xb4xx`/`0x8xxx`/`0x34xx`.

## Messages

Direction `send` = the plugin writes it; `recv` = opcode is registered in the plugin's per-opcode handler table
(`CMainWindow` constructor, `param_1[opcode+0x1c] = handler`, table cleared at CAS.dll, dispatcher at
CAS.dll — `handler = *(code**)(param_1 + 0x70 + opcode*4)`, so `opcode = tableIndex - 0x1c`).

| Direction | Opcode | Name (descriptive) | Body layout (field: type, in order) | Function | Confidence |
|---|---|---|---|---|---|
| send | `0x7203` | relay envelope → shard server | `targetBodyId: u16`, `innerOpcode: u16`, `innerPayload` | `FUN_10001e30` @ CAS.dll FUN_10001e30 (appends) | HIGH for the envelope (proven again inline at CAS.dll FUN_10001e30); inner payload of *this* site unconfirmed (inner opcode not visible) |
| send | `0x7203` inner `0x4009` | ask a shard for a character by name | `targetBodyId: u16`, `innerOpcode: u16 = 0x4009`, `nameLen: u16`, `name: bytes` | `FUN_1000bee0` @ CAS.dll FUN_1000bee0 — widths written inline (u16 bodyId, u16 `0x4009`, u16 len, bytes) | HIGH |
| send | `0x7203` inner `0x400a` | ask a shard for a character + one flag | `targetBodyId: u16`, `innerOpcode: u16 = 0x400a`, `flag: 1 byte`, `nameLen: u16`, `name: bytes` | `FUN_1000b860` @ CAS.dll FUN_1000b960, `FUN_1000b960` @ CAS.dll FUN_1000b860 | HIGH on layout, unconfirmed on the meaning of the 1-byte flag (the two calls differ only in the error text `"… ErrCode : OTR %d"` vs `OTT`) |
| send | `0x7416` | GM-call chat-session operation (open/invite, close, send chat) | `op: u8` (0 = invite, 1 = close session, 2 = chat line — proven by the result decoder, see below) + operation-specific tail | `FUN_100032d0` @ CAS.dll FUN_10003330, `FUN_10003330` @ CAS.dll FUN_100058a0, `FUN_100058a0` @ CAS.dll FUN_10002dd0 | unconfirmed — the tail is rebuilt at three sites with different, only partly visible field lists: (`u8` + record at obj+0x90), (`u8` + record at obj+0x90 + call into `FUN_10002dd0` = `[u16 len][chars]`), (`param_4` + `param_5`); the chat text is the object field at +0x90 |
| send | `0x7418` | GM-call chat-log upload, sent as a CMassiveMsg (`0x600d` multi-part). It WRITES: the console sends it when it closes a chat session | `serial: u32` (session +0x88), `shardId: u16` (session +0x98), `characterName: [u16 len]bytes` (session +0x9c), `conversation: [u16 len]bytes` | `CAS.dll FUN_10005680` | HIGH on the widths (literal arguments of `FUN_1001c3e0`). The last string is the chat lines of the session joined (list at session +0xd4, 0x1c bytes per line) by the loop at 0x100056fd to 0x1000575c, which stops before the text would pass 0xfa0 (4000) bytes. There is no account string. `FUN_10005bf0` calls `FUN_10005680` in its operation 1 (close) branch. What the server does with the log is not in the retail binaries |
| send | `0x7419` | CAS search | `begin: [u16 len]bytes`, `end: [u16 len]bytes`, `category: u8`, `finishType: u8`, `shardId: u16`, `serial: u32`, `reportUser: [u16 len]bytes`, `reportChar: [u16 len]bytes`, `targetChar: [u16 len]bytes` | `CAS.dll FUN_10010700` | HIGH on widths (the `edi` loads at 0x1001097d = 1, 1, 0x1001099a = 2, 0x100109ab = 4). begin and end are `%d-%d-%d %02d:%02d:%02d` (format string at 0x1007fd24; month and day are NOT zero padded) from the pickers 0x3ea/0x3eb and 0x3ec/0x3ed ("Period"); category = combo 0x413 "Category" (default 0xff); finishType = combo 0x405 "Type of Fin" (default 0xff); shardId = combo 0x410 "Shard" (default 0xffff); serial = edit 0x3e8 "Serial" (numeric, `"%s - Not Numeric!"`); reportUser = edit 0x411 "Report User" (account, under 128 chars), reportChar = edit 0x412, targetChar = edit 0x414 (names, under 16 chars) |
| send | `0x741b` | CAS query search | `shardId: u16`, `queryBy: u8`, `query: [u16 len]bytes`, `begin: [u16 len]bytes`, `end: [u16 len]bytes` | `CAS.dll FUN_10007f10` | HIGH. shardId = item data of combo 0x410 "Shard" (2 bytes at 0x10008111, error `"Select Shard plz"`); queryBy = item data of combo 0x413 "Query By" (1 byte at 0x1000811d, error `"Select Category plz"`); query = edit 0x418 "QueryString" (at most 20 bytes, `"Too long query string!"`); begin and end as for 0x7419. The older reading `[u16 category][u8 flag][str][str][query]` had the order wrong |
| send | `0x3414` | CAS item action, as a multi-part `0x600d` message | `action: u8`, `casIndex: u32`, then by action: 1 update category `[u8 category]` (`FUN_1000b760`); 2 take charge, no tail (`FUN_1000be90`); 3 drop charge / move to wait list `[str GM name][str memo]` (`FUN_1000ba60`); 4 set unable `[str GM name][str memo]`; 5 set completed `[str GM name][str memo][str answer]` (the console refuses an empty answer). The memo is edit 0x40c, the answer edit 0x40d. Action 0 ("Add item") is only ever a push from the server | `CAS.dll FUN_1000b760`, `FUN_1000ba60`, `FUN_1000be90` | HIGH on shapes; the action codes match the codes of the `0x3415` answer. The GM name is a window string at +0x2e4 (name inferred) |
| send | `0x741a` | CAS statistics request | `category: u8`, `begin: [u16 len]bytes`, `end: [u16 len]bytes` | `FUN_10012070` @ CAS.dll 0x100122e4 | HIGH on the opcode (**corrected 2026-12-12**: the decompile drops the alloc argument, the image has `push 0x741a` at `0x100122e4` right before the call; the earlier guess `0x7413` was wrong). The three appends follow at `0x1001233a` (1 byte), `0x1001233f`, `0x1001234a` (two `[u16 len]` strings). Answered by `0xb41a`. Not answered by the retail GlobalManager (see the live section) |
| send | `0x7413` | CAS list request | one byte, `0` | click handler of control `0x3f5` (`LAB_1000b6d0`, CAS.dll 0x1000b72a) | HIGH (image `0x1000b72a` `push 0x7413`, then a 1-byte append of a zeroed local at `0x1000b73f`/`0x1000b744`). The handler first empties the list view (`0x1009`) and the detail fields (`FUN_1000ac20`), so it is the operator's reload-the-list action. Answered by `0xb413` |
| recv | `0xb203` | relay result for `0x7203` | one whole message (`0x7203` body carried back) | handler `&LAB_10009ee0` @ CAS.dll LAB_10009ee0 — body not decompiled | unconfirmed (opcode HIGH, body not recoverable from this export) |
| recv | `0xb413` | list result (answer to `0x7413`) | not decompiled | `&LAB_10009ea0` @ CAS.dll LAB_10009ea0 | unconfirmed |
| recv | `0xb416` | GM-call chat-session result | `operation: u8`, `result: u8` (`FUN_10005bf0` @ CAS.dll FUN_10005480). `result == 2` = failure: `FUN_10005480(operation)` prints the failure text and, for operation 0 only, one more `u32` is read (`FUN_100073b0`); other operations read nothing. `result != 2`: operation 0 = `u32` + `u32` (two `FUN_100073b0` reads, then `"GMCall[%u] registered"`); operation 1 = `u32` (`"GMCall Session[%u] does not exist"`); operation 2 = `u32` + `[u16 len]text` (`FUN_10007600`, clamped like the `0x3415` string); any other operation falls to the default branch and reads nothing. Trailing bytes are not rejected | registered as `&LAB_10009f70` @ CAS.dll FUN_10005bf0 | HIGH on layout; the `0xb416` binding is by opcode arithmetic only |
| recv | `0xb418` | chat-log result (`"GMCallChatLog with [%s, %s] Succeeded/Failed"`) | not decompiled | `&LAB_10009fb0` @ CAS.dll LAB_10009fb0 | unconfirmed |
| recv | `0xb419` | CAS search result (`"CAS Search result received"`) | not decompiled | `&LAB_10009fc0` @ CAS.dll LAB_10009fc0 | unconfirmed |
| recv | `0xb41a` | statistics result (answer to `0x741a`) | not decompiled | `&LAB_10009fe0` @ CAS.dll LAB_10009fe0 | unconfirmed |
| recv | `0xb41b` | CAS search result (query search) | not decompiled | `&LAB_1000a000` @ CAS.dll LAB_1000a000 | unconfirmed |
| recv | `0x3415` | item update push, the answer or broadcast of `0x3414` | `code: u8`, `flag: u8`; `flag == 2` is a failure (`"Failed To Update [Add Item/Category/Take Charge/Drop Charge/Unable/Processed]"`) and nothing more is read; else by code: 0 new item = one CasItem row as in `0xb413` without its `more` byte (`"A new CasItem[%d] issued!"`); 1 `[u32 casIdx][u8 category]`; 2, 3, 4 `[u32 casIdx][str][str]`; 5 `[u32 casIdx]` | `CAS.dll FUN_1000d260` (registered as `LAB_10009ec0`, table slot 0x3431) | HIGH. An earlier version of this library read this opcode as the GM-call event push; that layout belongs to `0x3417` |
| recv | `0x3417` | GM-call chat session event push | `event: u8`, `gmcallId: u32`, and for `event == 3` a `[u16 len]text`: 0 `"GMCall[%d] Accepted"`, 1 `"Denied"`, 2 `"Closed by User"`, 3 opens the chat window with the text | `CAS.dll FUN_10005f00` (registered as `LAB_10009f90`, table slot 0x3433) | HIGH on layout and binding. The GlobalManager writes `0x3417` as `[u8][u32 id]` (its GM-call chat session class) |
| recv | `0x8009` | answer to the relayed inner request `0x4009` (character lookup) | not decompiled | `&LAB_10009f00` @ CAS.dll LAB_10009f00 | unconfirmed — pairing is inferred from `0x4009 + 0x4000`, and `0x4009` is the one relayed inner opcode proven at CAS.dll LAB_10009f00 |
| recv | `0x800a` | answer to the relayed inner request `0x400a` | not decompiled | `&LAB_10009f20` @ CAS.dll LAB_10009f20 | unconfirmed — pairing inferred from `0x400a + 0x4000` (inner opcode written) |

## Request → answer pairing and result codes

| Request | Answer | Notes |
|---|---|---|
| `0x7203` (relay) | `0xb203` | relay result; handler registered at CAS.dll |
| `0x7203` → inner `0x4009` | `0x8009` | inferred by the `+0x4000` answer rule; both opcodes are visible in the export but the binding itself is not shown |
| `0x7203` → inner `0x400a` | `0x800a` | same |
| `0x7416` | `0xb416` | `{operation u8, result u8}` + operation tail, CAS.dll (see the `0xb416` row) |
| `0x7418` | `0xb418` | the success path prints `"GMCallChatLog with [%s, %s] Succeeded"`, the failure path `"… Failed"` |
| `0x7419` | `0xb419` | `"CAS Search result received"`; `"Too many items [%u items]! Not enough memory!!!!"` |
| `0x741b` | `0xb41b` | same search-result family |
| `0x741a` (statistics) | `0xb41a` | `"%d statistics data received"`, `"Unknown statistics category!"` |
| `0x7413` (list reload) | `0xb413` | answer body not decompiled |
| `0x3414` | `0x3415` | the item action is answered (and broadcast) as `0x3415` (`FUN_1000d260`); `0x3417` is a different message, the GM-call chat session event |

Result / error codes that the export does fix:

* `0x7416` result (`FUN_10005bf0`, CAS.dll FUN_10005bf0): byte 1 = `operation` (0 invite / 1 close / 2 chat); byte 2
  = `result`, and only `result == 2` takes the failure path (CAS.dll FUN_10005bf0), which then maps the **operation** — not the
  result — to the operator message: `FUN_10005480` @ CAS.dll FUN_10005480 prints `"CAS- Failed to invite user"`,
  `"CAS- Failed to close session"`, `"CAS- Failed to send chatting message"`, and
  `"CAS- Unknown Operation!"` for anything else. So the visible failure text only distinguishes the
  operation; the numeric result code is not decoded to a message anywhere in this export.
* `0x3417` event (`FUN_10005f00`, CAS.dll FUN_10005f00): `0 = accepted`, `1 = denied`, `2 = closed by user`,
  `3 = open the chat window`.
* `0x7203` / character lookup: `"Character [%s] is not exists or offline."` (the reply for an unsatisfied lookup)
  is raised from the `0x4009`/`0x8009` path; the `ErrCode` letters printed in `"Cannot Find CAS Data [ErrCode : … %d]"`
  (`ORS`, `OTR`, `OTT`, `OC`, `OPI`, `ORC`, `OCJA`) are local look-up failures inside the plugin's own list
  (e.g. `OTR`, `OTT`, `OC`), each followed by the item index — they are not wire result codes.

## Open questions

1. **`0x7203` inner opcodes.** Two of the five relay sites (CAS.dll) pass the inner opcode in a way
   the export does not show. `0x4009` and `0x400a` are proven; the send
   (function `FUN_10001e30`, "Type Character Name Plz..") and the statistics send are not.
2. **`0x7416` body tail.** The same opcode is built at three sites with visibly different tails. Either the message has a variable, operation-dependent tail or one
   of the three is a different operation that reuses the opcode; the export cannot separate them.
3. **`0xb41a` statistics record.** The record size per category is proven (2 = 0x34, 3 = 0x16, 4 = 0x15, 5 and 6 = 0x28; each is a key part plus five `u32` counters) but the key part types and the counter names are not.
4. **CasItem row.** Widths are proven (`u32` serial, `u8` state, 16-byte date-time, `u16` shard, `u32`, four strings, `u8`, 16-byte date-time, three strings, `u8`, one string); the meaning of the four strings and the two small numbers is only partly known (the reporter and target character names are two of the strings). The bodies of `0xb413`, `0xb419` and `0x3415` code 0 are kept raw by the library.
5. **Handlers not decompiled.** Ten of the eleven `recv` handlers are `LAB_10009exx`/`LAB_1000a0xx` labels that
   this export never turned into functions, so their body layouts are unknowable from it. Two parsers
   (`FUN_10005bf0` and `FUN_10005f00`) *are* decompiled, but nothing in the export references them —
   their opcode binding was made by opcode arithmetic only.
6. **`0x741a` / `0x7413`.** RESOLVED 2026-12-12 from the DLL image: statistics = `0x741a`, list reload = `0x7413` (rows above). Original text: Answers `0xb41a` and `0xb413` are registered but only one plausible send (the
   statistics one) exists; the `0x741a` request was not found at all.
7. **`0x2209`.** A list-control reader in the same DLL special-cases opcode `0x2209` (CAS.dll) when it
   walks queued messages — it is a framework/broadcast message the plugin consumes outside its handler table;
   its body was not analysed here.
8. **`DAT_10092e04`.** `FUN_10044d10` @ CAS.dll FUN_10044d10 allocates a message on a *second* network object
   (`DAT_10092e04`), stamps `+0x1060` and pins the read cursor to 6 before sending it through
   `FUN_10028660(...)`; the opcode is the function argument (`param_1`). This looks like a second, session-scoped
   send path (the console relaying to a per-shard agent) whose opcode range was not identified.

## Live check on the retail test server (2026-12-11)

Label: accepted by retail server for `char`, `char-flag` and `events`; the requests below got no answer (not an acceptance).


* The retail GlobalManager registers handlers for `0x7001`-`0x7012`, `0x7100`, `0x7104`, `0x7200`-`0x7209`,
  `0x7300`-`0x7308` and `0x7400`-`0x7412` only. The CAS requests `0x7413` (stats), `0x7416` (chat), `0x7418` (chat log),
  `0x7419` (search) and `0x741b` (query) are not in that table, so this server cannot answer them; the 10 s silence seen
  for each of them is the retail behaviour of this cluster, not a layout error. Their request layouts stay unconfirmed.
* Whatever module serves them is not part of the test cluster.


`cas stats 1 20260101 20260102` (`0x741a`) and `cas list` (`0x7413`) got no answer within 10 s from the retail test server,
as expected: its GlobalManager registers `0x7400`-`0x7412` only. Opcodes and request layouts come from the DLL image, not
from an answer, so the answers `0xb41a` / `0xb413` stay unconfirmed.

## Console verbs

| Verb | Kind | Notes |
|---|---|---|
| `cas char`, `cas char-flag <body-id> <flag> <name>` | read | flag 1 = lookup for a CAS item, 2 = lookup to invite the player (CAS.dll 0x1000b8cc, FUN_10001e30); the answer's last `u32` is the character id, `0xffffffff` = not found or offline |
| `cas search`, `cas query`, `cas stats`, `cas list`, `cas events` | read | `search` and `query` take the dates as `Y-M-D h:m:s` text |
| `cas chat <op> <id>` | write | op 0 invite (id = the character id of the `char-flag 2` answer), 1 close and 2 chat line (id = the session id of the `0xb416` answer) |
| `cas action`, `action-flag`, `action-2text`, `action-3text` | write | the `0x3414` item action; the answer is the `0x3415` update, and a failed update gives exit 1 |

There is no `cas chat-log` verb: `0x7418` uploads a conversation for the server to store, and a read verb of that name was wrong.
The library still has `BuildChatLogRequest` for it.
