# SR_Scheduler.dll — message inventory

Source: `SR_Scheduler.dll` (Ghidra 12.1.2 export of the retail
`SMPlugins\SR_Scheduler.dll`). Every line number below was read in that export.

Framework facts used here: entry point `CreatePlugin(sPluginCreateInfo *)` @ SR_Scheduler.dll stores the
plugin's `ISMNet` (`DAT_10091020 = *(int **)(param_1 + 4)`), the console-side interface
(`DAT_1009101c`, used for the server list), a callback and a manager object
(`DAT_10091028 = (**(code **)(*DAT_10091020 + 0x2c))()`). `(**(code **)(*DAT_10091020 + 8))(opcode)` allocates a
message and `+0x10` sends it. A message keeps its opcode at `+0x1050`, the write cursor/limit at
`+0x103e`/`+0x104c`, the body at `+0x1034`, the length word at `+0x1054` and the read cursor at `+0x103c`.
`FUN_10006000(ptr)` is the raw append (`_memcpy` of `unaff_DI` bytes, cursor bump,
length-word rewrite) — **the width lives in the `DI` register, which this export does not render**;
`FUN_10007f50()` is the string append (`[u16 len][bytes]`); `FUN_10018610(dest,n)` is
the multi-part read (`CMassiveMsg`, it pulls the next `0x600d` part when the current one is exhausted)
and `FUN_10007a50(std::string&)` reads a `[u16 len][bytes]` string.

## What the plugin is

SR_Scheduler is the **shard schedule editor and schedule log viewer**. It owns two tab pages, both created in
`FUN_10001250` and titled with the literals `"Schedule Controler"` and `"Schedule Log"`,
each with its own message sink and its own per-opcode handler table. The controler page lists the *schedule
definitions* of a shard (columns, `"Schedule Define Name"`) and, for the selected definition,
its *schedules* (columns, `"Schedule Type"`, `"Param"`); the log page lists what actually
ran (columns : `"Log Idx"`, `"Server Type"`, `"ServerBodyID"`, `"Schedule Define Name"`,
`"Schedule Idx"`, `"Occurrence Type"`, `"Occurrence Time"`). Editing is done in a dialog opened by button `0x3f0`
(`FUN_100087d0(0x3f0,FUN_100034e0,…)`): it refuses to work without a shard/definition selection
(`"Please, Choose the Shard or Schedule Define !!"`, `"Please, Choose the Schedule"`), collects ~11
fields from its controls (the shard index, the selected definition index via `FUN_10002d90`, two
date-time pickers via `FUN_100146d0(0)`, and the edit boxes `0x3fb`, `0x3fc`, `0x3fd`, `0x414`, `0x40d`,
`0x40a`), validates the day value (`"^2Day Value is wrong !! "`) and
finally either creates or updates a schedule. Every request is a `0x7203` relay to one shard's body
(`FUN_10002f60` / `FUN_10006d40` both resolve the selected shard record through
`(**(code **)(*DAT_1009101c + 0x24))(index)` and return the record word at `+0x226`), and every answer arrives as a
multi-part `0x600d` message whose inner opcode is the `0x80xx` value.

## Messages

The plugin has two sinks, each with a table cleared by `_memset(x + 0x1f, 0, 0x3fffc)` and indexed as
`handler = *(code**)(x + 0x7c + opcode*4)` for a single message (`+0x1050`) and `x + 0x7c + *(ushort*)(msg+0x1e)*4`
for a `0x600d` part — so **`opcode = tableIndex - 0x1f`**:

* `CScheduleControler` (object base = plugin `+0x124`, dispatcher `FUN_10002390`, table cleared in
  `FUN_100021e0`). Registrations: `in_EAX[0x8038] = FUN_10003d80`, `in_EAX[0x8039] = FUN_10003f50`, `in_EAX[0x803a] = &LAB_100042f0` → opcodes `0x8019`, `0x801a`, `0x801b`.
* `CScheduleLog` (object base = plugin `+0x40214`, dispatcher `FUN_10006ad0`, table cleared in
  `FUN_100069b0`). Registration: `unaff_ESI[0x803f] = FUN_10007450` → opcode `0x8020`.

These are the only four registrations in the DLL (`= (int)FUN_` / `= (int)&LAB_` search) and the only four send
sites (`DAT_10091020` appears,).

| Direction | Opcode | Name (descriptive) | Body layout (field: type, in order) | Export function + line | Confidence |
|---|---|---|---|---|---|
| send | `0x7203` inner `0x4019` | create/replace a shard's schedule definition (from the editor dialog, "new" mode) | `targetBodyId: u16` (shard record `+0x226`), `innerOpcode: u16 = 0x4019` (not visible — inferred, see open question 1), then six `FUN_10006000` appends after the 0x7203 envelope: body id, inner opcode, then FOUR payload fields (a zero slot, the definition index — `FUN_10002d90` only prepares it, as `FUN_10002e90` does for 0x401b —, a stack slot and the dialog object); the export does not say whether this request lists definitions or creates a schedule, so the CLI exposes ONE verb, `defines` (writes=true, needs --yes), `create` was removed | `FUN_10002fa0` @ SR_Scheduler.dll FUN_100034e0 (alloc, send), called from the editor dialog `FUN_100034e0` | CAPTURE_GATED — envelope and `targetBodyId` HIGH (`FUN_10002f60` returns `*(undefined2*)(record + 0x226)`); **every payload field width and three of the four payload sources are not fixed by the export** (`FUN_10006000` reads its width from `DI`,) |
| send | `0x7203` inner `0x401b` | update/modify the selected schedule | `targetBodyId: u16`, `innerOpcode: u16 = 0x401b` (literal), `field3: 1 byte` (source `&stack0xfffffff7`), `field4` = 0, `scheduleIndex` (from `FUN_10002e90` = `_atol` of the edit box at object `+0x40080`), `field6` (source `unaff_retaddr`) | `FUN_10003060` @ SR_Scheduler.dll FUN_100034e0 (send), called from the editor dialog `FUN_100034e0` | CAPTURE_GATED — `0x401b` and the `0x7203` envelope are HIGH (both literals visible); widths of fields 3-6 are not shown, and fields 3/6 are stack slots the export does not resolve |
| send | `0x7203` inner `0x401a` | ask for the schedule list of the selected definition | `targetBodyId: u16`, `innerOpcode: u16 = 0x401a` (literal), `defineIndex: 1–4 bytes` (the `_atol` value of `FUN_10002d90`) | `FUN_10003440` @ SR_Scheduler.dll LAB_100033c0 (send) — reached from the list-selection handler (`LAB_100033c0`, registered for controls `0x3e9` and `0x40b`) | CAPTURE_GATED — opcodes HIGH, `defineIndex` width unknown (the `_atol` result is stored in a `uint` slot, but the append width is `DI`) |
| send | `0x7203` inner `0x4020` | ask for the schedule log of one shard over a period | `targetBodyId: u16` (from `FUN_10006d40` = clicked shard), `innerOpcode: u16 = 0x4020` (literal), `beginTime: [u16 len]bytes`, `endTime: [u16 len]bytes` — both are `%02d-%02d-%02d %02d:%02d:%02d` strings built from the two date-time pickers `0x41a` (formatted) and `0x41b` (formatted) | `FUN_10007020` @ SR_Scheduler.dll FUN_10006d40 (send), registered for button `0x41f` | HIGH — the shard-state guard (`*(int *)(iVar6 + 0x10) < 4` → `"^2Shard do not ready…"`), the shard guard (`"^2Shard is not clicked !!"`) and the two `[u16 len]bytes` strings are all explicit |
| recv | `0x8019` | schedule-definition list of one shard | `result: u8` (read into `local_ca5`, never), `count: u32` (stored into the list control `FUN_10014ad0` = set item count), `more: u8`; then while `more != 0`: `defineIndex: u32`, `name: char[0x7c = 124]`, `description: char[2000]`, `more: u8` | handler `FUN_10003d80` @ SR_Scheduler.dll FUN_10018610; list cleared (`0x1009` LVM_DELETEALLITEMS), rows written (columns 0/1/2 = index, name, description) | HIGH on every width/loop flag (all four are literal `FUN_10018610(ptr,n)` sizes) and on the column mapping; CAPTURE_GATED on the meaning of the leading `u8` |
| recv | `0x801a` | schedule list of one definition | `field1: u8`, `field2: u8` — the export decompiled only these two reads; the list it clears first (object `+0x400e4`) is never re-filled in the emitted body | handler `FUN_10003f50` @ SR_Scheduler.dll FUN_10003f50 | CAPTURE_GATED — the export marks this function "Removing unreachable block" and cut the record loop; only the two 1-byte reads survive |
| recv | `0x801b` | result of the create/update request | not decompiled (the handler is a bare label) | handler `&LAB_100042f0` @ SR_Scheduler.dll LAB_100042f0 (label declared) | CAPTURE_GATED |
| recv | `0x8020` | schedule-log page | `result: u8` (compared with `1`; anything else → `"^2Result is Failed !! "`), `more: u8`; then while `more != 0`: `logIndex: u32`, `serverType: [u16 len]bytes` (read by `FUN_10007a50`), `serverBodyId: u32`, `defineName: [u16 len]bytes`, `scheduleIndex: u32`, `occurrenceType: [u16 len]bytes`, `occurrenceTime: 16 bytes` (decoded to a `%02d-%02d-%02d %02d:%02d:%02d` string), `more: u8` | handler `FUN_10007450` @ SR_Scheduler.dll FUN_10007a50; list cleared, seven columns written | HIGH on the two `u8` flags, the three `u32`s, the 16-byte time and the three `[u16 len]bytes` strings (all explicit sizes); CAPTURE_GATED on the 16-byte time layout |

## Request → answer pairing and result codes

| Request | Answer | Notes |
|---|---|---|
| `0x7203` → `0x4019` | `0x8019` | create/replace; `0x4019 + 0x4000 = 0x8019`. The answer is the **definition list**, which is what the editor needs after a create (the list handler fills the list control). The alternative — that the create is answered by `0x801b` and `0x4019` is a plain list request — cannot be excluded because the `0x801b` handler was never decompiled |
| `0x7203` → `0x401a` | `0x801a` | schedule list of one definition; `0x401a + 0x4000 = 0x801a` (literal `0x401a`, handler) |
| `0x7203` → `0x401b` | `0x801b` | update; `0x401b + 0x4000 = 0x801b` (literal `0x401b`, handler) |
| `0x7203` → `0x4020` | `0x8020` | log page; `0x4020 + 0x4000 = 0x8020` (literal `0x4020`, handler) |

Result / error codes the export fixes:

* `0x8020` byte 1 = `result`, compared only with `1`: `1` → the rows are read, anything else →
  `"^2Result is Failed !! "` (error level `0x2000000`). No other numeric value is decoded.
* `0x8019` byte 1 is read into `local_ca5` and never used, so no result code is interpreted for the
  definition list; the list is filled unconditionally.
* All refusals in this plugin are **local, before sending**: `"Please, Choose the Shard or Schedule Define !!"`, `"Please, Choose the Schedule"`, `"^2Day Value is wrong !! "`, `"^2Shard is not
  clicked !!"`, `"Not found Shard"`, `"^2Shard do not ready, Wait for some minutes and Retry !! "`
  (shard record field `+0x10` must be `>= 4`).

**Cross-check from the server side.** The ShardManager's `0x8019` producer (`FUN_004721b0`,
`SR_ShardManager.exe.c:106462-106472`) allocates the message with `0x8019`, appends `[u8 1]`, then a `u32`
(`_time32(0)`) and only afterwards hands the DB rows to the writer, so the console's leading byte is a `1`
result flag and its `u32` sits exactly where the production side writes a server timestamp (the console feeds
it to `FUN_10014ad0`, its list item count). That answers open question 4 and refines question 5.

## Open questions

1. **`0x4019` body.** `FUN_10002fa0` calls the append helper six times (body id, opcode, four payload fields)
   but five of the six arguments are printed as stack slots (`&stack0x00000000`, `&stack0xfffffff7`, `unaff_retaddr`)
   and the inner opcode never appears as a literal. The opcode `0x4019` is inferred from the handler table
    and from the padding of the two sibling requests, not read. A live capture of one "create schedule"
   click is the only way to fix this body.
2. **Widths of everything appended through `FUN_10006000`.** The helper copies `unaff_DI` bytes; the
   `DI` load is not in the export at any of the 13 call sites, so `0x4019`/`0x401a`/`0x401b` payload widths are
   unknown (the `0x4020` strings and the `0x7203`/inner-opcode words are the exceptions — the first has its own
   `[u16 len]` writer, the second is provably a 2-byte opcode by the `0x801b`/`0x8020` pairings).
3. **`0x801a` parser.** `FUN_10003f50` is emitted with two "Removing unreachable block" comments and
   "`__alloca_probe` replaced with injection"; it clears the schedule list and then reads only two
   single bytes, so the record that must follow is missing from the export. `LAB_100042f0` (`0x801b`)
   was never decompiled at all, so the create/update result body is unknown.
4. **`0x8019` leading byte.** It is read into `local_ca5` and dropped; the sibling `0x8020` handler uses the
   same position as a `1 = ok` flag. The ShardManager's producer writes a literal `1` there (see the
   cross-check above), so it is a result code, not a mode.
5. **What the `u32` in `0x8019` is.** It is passed to `FUN_10014ad0`, which stores it in the object at
   `+0x24` — a list-control item count, not a per-record field, so the record loop's own count comes from
   the `u8 more` flags. Whether the server also uses it as "total rows" is not shown.
6. **The 16-byte occurrence time (`0x8020`).** It is passed to `FUN_100078c0` and formatted as
   `"%02d-%02d-%02d %02d:%02d:%02d"` but the six component widths inside the 16 bytes are not
   resolved by the export.
7. **Discovery path for the two list requests.** Neither `0x4019` nor `0x401a` has a visible call site other than the
   dialog call and the `LAB_100033c0` selection handler, both of which live in functions the
   decompiler cut short; the "refresh the definition list on page open" path (which must also send `0x4019`, as its
   answer is the list) was not found.
