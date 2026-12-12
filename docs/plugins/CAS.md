# CAS.dll — message inventory

Source: `CAS.dll` (Ghidra 12.1.2 export of the retail `SMPlugins\CAS.dll`).
Every line number below was read in that export. Framework facts used: a message object carries the opcode at
`+0x1050`, the write cursor/length at `+0x103e`/`+0x104c`, the read cursor/length at `+0x103c`/`+0x103e`
and the body buffer at `+0x1034`; `(**(code **)(*netptr + 8))(opcode)` allocates a message,
`(**(code **)(*netptr + 0x10))(msg)` sends it (`netptr` = `DAT_10092db8`, set from the plugin's `ISMNet` at
line 2856); `CMassiveMsg` (`FUN_1001c390` alloc / `FUN_1001c790(opcode)` / `FUN_1001c3e0(ptr,len)` append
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

| Direction | Opcode | Name (descriptive) | Body layout (field: type, in order) | Export function + line | Confidence |
|---|---|---|---|---|---|
| send | `0x7203` | relay envelope → shard server | `targetBodyId: u16`, `innerOpcode: u16`, `innerPayload` | `FUN_10001e30` @ CAS.dll FUN_10001e30 (appends) | HIGH for the envelope (proven again inline at CAS.dll FUN_10001e30); inner payload of *this* site CAPTURE_GATED (inner opcode not visible) |
| send | `0x7203` inner `0x4009` | ask a shard for a character by name | `targetBodyId: u16`, `innerOpcode: u16 = 0x4009`, `nameLen: u16`, `name: bytes` | `FUN_1000bee0` @ CAS.dll FUN_1000bee0 — widths written inline (u16 bodyId, u16 `0x4009`, u16 len, bytes) | HIGH |
| send | `0x7203` inner `0x400a` | ask a shard for a character + one flag | `targetBodyId: u16`, `innerOpcode: u16 = 0x400a`, `flag: 1 byte`, `nameLen: u16`, `name: bytes` | `FUN_1000b860` @ CAS.dll FUN_1000b960, `FUN_1000b960` @ CAS.dll FUN_1000b860 | HIGH on layout, CAPTURE_GATED on the meaning of the 1-byte flag (the two calls differ only in the error text `"… ErrCode : OTR %d"` vs `OTT`) |
| send | `0x7416` | GM-call chat-session operation (open/invite, close, send chat) | `op: u8` (0 = invite, 1 = close session, 2 = chat line — proven by the result decoder, see below) + operation-specific tail | `FUN_100032d0` @ CAS.dll FUN_10003330, `FUN_10003330` @ CAS.dll FUN_100058a0, `FUN_100058a0` @ CAS.dll FUN_10002dd0 | CAPTURE_GATED — the tail is rebuilt at three sites with different, only partly visible field lists: (`u8` + record at obj+0x90), (`u8` + record at obj+0x90 + call into `FUN_10002dd0` = `[u16 len][chars]`), (`param_4` + `param_5`); the chat text is the object field at +0x90 |
| send | `0x7418` | GM-call chat-log request (account + character), sent as a CMassiveMsg (`0x600d` multi-part) | `key: u32` (record +0x88), `field: u16` (record +0x98), `accountLen: u16`+`account`, `charLen: u16`+`charName` | `FUN_10005680` @ CAS.dll FUN_1001c390 (`FUN_1001c390` alloc, `FUN_1001c790(0x7418)`, `FUN_1001c600` send), widths explicit via `FUN_1001c3e0(&x,4)`, `(x,2)`, `(x,2)`, `(x,2)` | HIGH (all four widths are literal arguments of the append helper; framing is the same CMassiveMsg path as `0x3414`) |
| send | `0x7419` | CAS search | `s1: [u16 len]bytes`, `s2: [u16 len]bytes`, four numeric fields (raw appends; read as `u8,u8,u32,u32`), `s3`, `s4`, `s5: [u16 len]bytes` -- FIVE strings in total | `FUN_10010700` @ CAS.dll FUN_10002dd0 (`FUN_10002dd0` x2, `FUN_10002390` x4, `FUN_10002dd0` x3) | CAPTURE_GATED on the four numeric widths and on which UI field feeds which string slot (pointers are register-borne); the dialog's guards (`"The length of User Account must be less than 128"`, `"The length of character name must be less than 16"`) cover only three edits, so the slots are named `text1..text5` |
| send | `0x741b` | CAS search by free-text query + category + shard | `field1: 2 bytes`, `flag: 1 byte`, `str1: [u16 len]bytes`, `str2: [u16 len]bytes`, `query: [u16 len]bytes` | `FUN_10007f10` @ CAS.dll FUN_10007f10 | CAPTURE_GATED — the two leading appends are pointer expressions (`&piStack_8c`, `&uStack_9c+3`) whose widths the export does not fix; the strings are guarded by `"Select Category plz"`, `"Select Shard plz"` and `"Too long query string!"` |
| send | `0x3414` | CAS item action, as a multi-part `0x600d` message | `action: u8`, `casIndex: u32`, then a tail chosen by SHAPE: flag shape `u8` (`FUN_1000b760`); three-string shape (`FUN_10007760`, `FUN_1000f620`, `FUN_10007760`); two-string shape; no-tail shape `FUN_1000be90` = literal `u8 2` + `u32`. Every string is `[u16 len][bytes]` (`FUN_10007760`, `FUN_1000f620`). The shape is selected by the combo index `iVar2 = FUN_10020ca0()`; the action byte written is an unshown stack local | `FUN_1000b760` @ CAS.dll FUN_1000ba60, `FUN_1000ba60` @ CAS.dll FUN_1000be90, `FUN_1000be90` @ CAS.dll FUN_1000b760 | HIGH on the shapes (literal widths), CAPTURE_GATED on the action-value <-> shape relation and on what each string means |
| send | `0x741a` | CAS statistics request | `category: u8`, `begin: [u16 len]bytes`, `end: [u16 len]bytes` | `FUN_10012070` @ CAS.dll 0x100122e4 | HIGH on the opcode (**corrected 2026-12-12**: the decompile drops the alloc argument, the image has `push 0x741a` at `0x100122e4` right before the call; the earlier guess `0x7413` was wrong). The three appends follow at `0x1001233a` (1 byte), `0x1001233f`, `0x1001234a` (two `[u16 len]` strings). Answered by `0xb41a`. Not answered by the retail GlobalManager (see the live section) |
| send | `0x7413` | CAS list request | one byte, `0` | click handler of control `0x3f5` (`LAB_1000b6d0`, CAS.dll 0x1000b72a) | HIGH (image `0x1000b72a` `push 0x7413`, then a 1-byte append of a zeroed local at `0x1000b73f`/`0x1000b744`). The handler first empties the list view (`0x1009`) and the detail fields (`FUN_1000ac20`), so it is the operator's reload-the-list action. Answered by `0xb413` |
| recv | `0xb203` | relay result for `0x7203` | one whole message (`0x7203` body carried back) | handler `&LAB_10009ee0` @ CAS.dll LAB_10009ee0 — body not decompiled | CAPTURE_GATED (opcode HIGH, body not recoverable from this export) |
| recv | `0xb413` | list result (answer to `0x7413`) | not decompiled | `&LAB_10009ea0` @ CAS.dll LAB_10009ea0 | CAPTURE_GATED |
| recv | `0xb416` | GM-call chat-session result | `operation: u8`, `result: u8` (`FUN_10005bf0` @ CAS.dll FUN_10005480). `result == 2` = failure: `FUN_10005480(operation)` prints the failure text and, for operation 0 only, one more `u32` is read (`FUN_100073b0`); other operations read nothing. `result != 2`: operation 0 = `u32` + `u32` (two `FUN_100073b0` reads, then `"GMCall[%u] registered"`); operation 1 = `u32` (`"GMCall Session[%u] does not exist"`); operation 2 = `u32` + `[u16 len]text` (`FUN_10007600`, clamped like the `0x3415` string); any other operation falls to the default branch and reads nothing. Trailing bytes are not rejected | registered as `&LAB_10009f70` @ CAS.dll FUN_10005bf0 | HIGH on layout; the `0xb416` binding is by opcode arithmetic only |
| recv | `0xb418` | chat-log result (`"GMCallChatLog with [%s, %s] Succeeded/Failed"`) | not decompiled | `&LAB_10009fb0` @ CAS.dll LAB_10009fb0 | CAPTURE_GATED |
| recv | `0xb419` | CAS search result (`"CAS Search result received"`) | not decompiled | `&LAB_10009fc0` @ CAS.dll LAB_10009fc0 | CAPTURE_GATED |
| recv | `0xb41a` | statistics result (answer to `0x741a`) | not decompiled | `&LAB_10009fe0` @ CAS.dll LAB_10009fe0 | CAPTURE_GATED |
| recv | `0xb41b` | CAS search result (query search) | not decompiled | `&LAB_1000a000` @ CAS.dll LAB_1000a000 | CAPTURE_GATED |
| recv | `0x3415` | GMCall event push (accepted / denied / closed by user / open chat) | `event: u8`, `gmcallId: u32`, and for `event == 3` a `[u16 len]text` — proven by `FUN_10005f00` @ CAS.dll FUN_10007600: reads 1 byte then skips 4 bytes, then `switch` on the byte: 0 `"GMCall[%d] Accepted"`, 1 `"GMCall[%d] Denied"`, 2 `"GMCall[%d] Closed by User"`, 3 → `FUN_10007600` reads the `[u16 len][chars]` chat text (reader), then `FUN_100034c0(0,…)` opens the chat window | registered as `&LAB_10009ec0` @ CAS.dll FUN_10005f00 | HIGH on layout (parser read), binding by opcode arithmetic only |
| recv | `0x3417` | GMCall list/queue push (`"GMCall[%u] registered"`, `"A new CasItem[%d] issued!"`) | not decompiled | `&LAB_10009f90` @ CAS.dll LAB_10009f90 | CAPTURE_GATED |
| recv | `0x8009` | answer to the relayed inner request `0x4009` (character lookup) | not decompiled | `&LAB_10009f00` @ CAS.dll LAB_10009f00 | CAPTURE_GATED — pairing is inferred from `0x4009 + 0x4000`, and `0x4009` is the one relayed inner opcode proven at CAS.dll LAB_10009f00 |
| recv | `0x800a` | answer to the relayed inner request `0x400a` | not decompiled | `&LAB_10009f20` @ CAS.dll LAB_10009f20 | CAPTURE_GATED — pairing inferred from `0x400a + 0x4000` (inner opcode written) |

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
| `0x3414` | `0x3415` / `0x3417` | the item action is answered by the two `0x34xx` handlers; `0x3415` is definitely an event push (parser `FUN_10005f00`), so `0x3414` → `0x3417` is the more likely action reply — both are CAPTURE_GATED |

Result / error codes that the export does fix:

* `0x7416` result (`FUN_10005bf0`, CAS.dll FUN_10005bf0): byte 1 = `operation` (0 invite / 1 close / 2 chat); byte 2
  = `result`, and only `result == 2` takes the failure path (`:6379`), which then maps the **operation** — not the
  result — to the operator message: `FUN_10005480` @ CAS.dll FUN_10005480 prints `"CAS- Failed to invite user"`,
  `"CAS- Failed to close session"`, `"CAS- Failed to send chatting message"`, and
  `"CAS- Unknown Operation!"` for anything else. So the visible failure text only distinguishes the
  operation; the numeric result code is not decoded to a message anywhere in this export.
* `0x3415` event (`FUN_10005f00`, CAS.dll FUN_10005f00): `0 = accepted`, `1 = denied`, `2 = closed by user`,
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
3. **`0x7419` numeric field widths and string slots.** Four raw appends at CAS.dll carry no width information, and the five string appends take register-borne pointers, so the UI-field-to-slot mapping is open.
4. **`0x741b` leading fields.** The two appends are pointer expressions; only their order is known.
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
  for each of them is the retail behaviour of this cluster, not a layout error. Their request layouts stay CAPTURE_GATED.
* Whatever module serves them is not part of the test cluster.


`cas stats 1 20260101 20260102` (`0x741a`) and `cas list` (`0x7413`) got no answer within 10 s from the retail test server,
as expected: its GlobalManager registers `0x7400`-`0x7412` only. Opcodes and request layouts come from the DLL image, not
from an answer, so the answers `0xb41a` / `0xb413` stay CAPTURE_GATED.
