# SR_UserEdit.dll — message inventory

Source: `SR_UserEdit.dll` (Ghidra 12.1.2 export of the retail
`SMPlugins\SR_UserEdit.dll`). Every line number below was read in that export.

Framework facts used here: entry point `CreatePlugin(sPluginCreateInfo *)` @ SR_UserEdit.dll — it stores the
plugin's `ISMNet` (`DAT_100d6bc4 = *(int **)(param_1 + 4)`, used at every send), the console-side server
list (`DAT_100d6bc0`, whose slot `+0x24` resolves a shard index to a record, the record
word `+0x226` is the body id written into every `0x7203`), a manager object and a callback.
A message keeps its opcode at `+0x1050`, the write cursor/limit at `+0x103e`/`+0x104c`, the body at `+0x1034` and the
length word at `+0x1054` (write these fields directly).
`FUN_10010240(ptr)` is the raw append (`_memcpy` of `unaff_DI` bytes, cursor bump, length-word
rewrite) — **the width lives in `DI` and the export never shows the `DI` load**;
`FUN_10010630()` is the `[u16 len][bytes]` string append (it takes the length from a `std::string` at
`EBX+0x14`); `FUN_10016350()` is a second append helper used by the newer edit sites.

## What the plugin is

SR_UserEdit is the **character editor / repair tool**: it looks a character up by name, shows every editable field
and sends the changes (plus destructive operations) to the shard server that owns the character. The UI strings name
the whole surface: mode/validation (`"Severe Validate"`, `"Simple Validate"`, `"Validate!"`), character edit and delete (`"Failed To Edit Character: %s"`, `"CAUTION: Do you want delete this
character permanantly ?"` with the caption `"Character Delete"`, `"Succeeded To Delete Character"`
and the per-table failures `"Failed To Delete From _Char"/_User/_DeletedChar/Guild/…`, `"Cannot Delete
Guild Master Character"`, `"Invalid Character Slot"`, `"Not Existing User"`,
`"Not Existing Name"`, `"Character NOT Exists"`), level/stat editing (`"Invalid Percentage Value:
0~100"`, `"Invalid Current Level!"`, `"Invalid Max Level!"`, `"Current Level must be smaller than
Max Level!"`, `"Remain Stat Point must be %d!"`), the equipment view (`"Equipment"`,
`"Inventory"`, `"Avatar Inventory"`, `"Chest"`, the slot names `"Helm"`, `"Mail"`,
`"ShoulderGuard"`, `"Gauntlet"`, `"Pants"`, `"Boots"`, `"Weapon"`, `"Shield/Ammo"`, `"Extra"`, `"Earring"`,
`"Necklace"`, `"L-Ring"`, `"R-Ring"`), the item editor (`"ItemSerial must be numeric"`,
`"Item delete"`, `"Cannot add item, database mismatch! Ask system manager"`, the item detail lines
`"[ ^1Creator^0: %s ] "`, `"[ ^1OptLvl^0: %d ] "`, `"[ ^1Var^0: %I64d ] "`,
`"[ ^1MagOpt^0: "`, `"^2(RARE)^0"`, `"RefItem was not found!"`), character rename
(`"Updating CharName: %s -> %s"`), guild member editing (`"Modify Selected Member Nick"`,
`"please type guild name"`), the timed-job editor (`"CAUTION: DELETE TimedJob. continue?"`), the
training-camp editor (`"Invalid Rank Range! [1~5]"`, `"Cannot Delete TrainingCamp Mentor!!"`) and the
account lookup (`"please type user name"`, `"user name is under 128 bytes"`).

## Messages

The handler table is cleared (`_memset(param_1 + 0x1c, 0, 0x3fffc)` — base `+0x1c`, so
**`opcode = tableIndex - 0x1c`**) and dispatched (`handler = *(code**)(param_1 + 0x70 + opcode*4)`) and
 (a `0x600d` part, inner opcode at `+0x1e`). Three slots are filled and **all three handlers are
unresolved labels — this export contains no message parser at all**:

| table index | handler | opcode |
|---|---|---|
| `0xb21f` | `&LAB_10001740` | `0xb203` |
| `0x8023` | `&LAB_100018a0` | `0x8007` |
| `0xb42d` | `&LAB_10001720` | `0xb411` |

### Sends

37 allocate/send sites exist (`DAT_100d6bc4` is used). **36 of them are `0x7203` relays with inner opcode `0x4007`; one is a direct `0x7411` to the
division manager.** The common shape is

`targetBodyId: u16` (shard record `+0x226`) · `innerOpcode: u16 = 0x4007` · 2–4 one-byte selector fields ·
*(optional)* `[u16 len]bytes` string · *(optional)* further fixed-size fields.

The literal `0x4007` is visible, and raw-written; at the remaining
sites it is appended from a stack slot. `"H"` below = `bodyId + 0x4007`, `bN` = N one-byte fields, `S` = one
`[u16 len]bytes` string, `F` = further fixed-size appends taken from object fields.

**Reading `bN` (corrected).** The appends after the body id are the two-byte `0x4007` opcode followed by 1–3
selector bytes, so `bN` in the older rows counts the opcode append as one byte. The clearest evidence is the
item-edit site, where the opcode is a separate literal append and THREE bytes follow it
(`&uStack_38` = `0x4007`); the sites written as "b3" therefore carry two selector bytes. What each selector *contains* stays CAPTURE_GATED (open
question 2), so `src/smc/plugins/sr_user_edit.cpp` takes them as arguments.

| Direction | Opcode | Name (descriptive, from the nearest UI guard/status text) | Body layout | Export function + line | Confidence |
|---|---|---|---|---|---|
| send | `0x7203` inner `0x4007` | character lookup / generic char edit (guard `"please type char name or select shard"`) | H b3 S | `FUN_1000edd0` @ SR_UserEdit.dll FUN_1000edd0 (send) | CAPTURE_GATED (selector bytes + widths) |
| send | `0x7203` inner `0x4007` | character delete, confirmed (`"Character Delete"`) | H b3 S | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | character delete, full record | H b3 S + 8 more fields | send | CAPTURE_GATED — the eight trailing appends read the editor object at `param_1+0x30…+0x33` and `+0xc1…+0xc6` |
| send | `0x7203` inner `0x4007` | item edit by serial (`"ItemSerial must be numeric"`) | H(`0x4007`) b3 S; the same function builds a second message | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | item delete | H b3 S + 3 more | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | item delete (second/third variant) | H(`0x4007`) b3 S + F | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | item delete (third variant) | H(`0x4007`) b3 S + F | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | add item (`"Cannot add item, database mismatch! …"`) | H(`0x4007`) b3 S + F | send | CAPTURE_GATED |
| send | `0x7411` | **account lookup by user name** — direct request to the division manager, no shard body id | `userName: [u16 len]bytes` only; guards `"please type user name"` and `"user name is under 128 bytes"` | send | HIGH on the shape (one string, no body id, no inner opcode) and on `0x7411` (literal) |
| send | `0x7203` inner `0x4007` | edit after a shard lookup (`"cannot find shard information."`) | H(`0x4007`) b2 + F | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | rename a character (`"Updating CharName: %s -> %s"`) | H(`0x4007`) b2 + 3 fields then S: two selector bytes, `param_1+0x23`, a zero dword, `param_1+0x24`, a TEXT append from a register (`FUN_10016350`, a `[u16 len]` string), then the new name | send | CAPTURE_GATED — the two names in the log line come from `param_1+0x23`/`+0x24`; the register string is the old name |
| send | `0x7203` inner `0x4007` | character lookup / edit | H b3 S | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | character edit (guard `"character name is under %d bytes"`) | after 0x7203: body id, opcode slot c4, selector c2, selector c3, string FUN_10010630, then three object fields +0xa7/+0x2a/+0xaa; built as `(sel1, sel2, name, tail)` | send | CAPTURE_GATED (0x4007 store dropped; widths of the three tail fields) |
| send | `0x7203` inner `0x4007` | character lookup / edit | H b3 S | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | character edit with a raw-built header — the only site where the two selector bytes are literal | H (`0x4007` raw-written) then `1` and `0` as one byte each, then S and the tail `u16`, `u32`, `u32`, `u32`, `u16` — every width visible in the pointer type | send | HIGH on the header bytes and on the tail widths; CAPTURE_GATED on their values |
| send | `0x7203` inner `0x4007` | character lookup / edit | H b3 + F | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | **delete a timed job** (`"CAUTION: DELETE TimedJob. continue?"`) | H(`0x4007`) b3 + F | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | character lookup / edit | H b3 S | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | character edit (guard `"character name is under %d bytes"`) | H b3 S + 5 more | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | item edit by serial | H(`0x4007`) b3 S; a second message is built | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | item delete | H b3 S + F | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | item delete | H(`0x4007`) b3 S + F | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | item delete | H(`0x4007`) b3 S + F | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | add item | H(`0x4007`) b3 S + F | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | guild lookup (`"please type guild name"`) | H b2 S: `FUN_10016350` is a `[u16 len]` string append, so this is the guild name, not an opaque field | send | CAPTURE_GATED (selector bytes); HIGH on the tail being one string |
| send | `0x7203` inner `0x4007` | change a guild member's nickname (`"Modify Selected Member Nick"`) | H b2 then THREE strings (three `FUN_10016350` appends) | send | CAPTURE_GATED (selector bytes); HIGH on the three strings |
| send | `0x7203` inner `0x4007` | character edit, four selector bytes | H b4 S | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | guild edit, four selector bytes | H b4 S | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | edit with a numeric payload (`"Invalid Values!!"`) | H(`0x4007`) b2 + F: two selector bytes, two C-string appends, then a byte, `long lStack_c8` = 4 bytes on Win32 (decl), `auStack_d0[2]` and `auStack_c4[4]`: tail u8, u32, u16, u32 = 11 bytes (not 17; there is no `longlong`) | send | CAPTURE_GATED (selector bytes; the FUN_10010240 copy width is not shown) |
| send | `0x7203` inner `0x4007` | training-camp edit (`"please type Char name"`) | H(`0x4007`) b2 + F | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | delete a training-camp mentor (`"Cannot Delete TrainingCamp Mentor!!"`) | H(`0x4007`) b2 + F | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | training-camp edit (`"Cannot find shard information"`) | H(`0x4007`) b2 + F | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | character edit, four selector bytes | H b4 S | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | character edit (guard `"character name is under %d bytes"`) | H(`0x4007`) b3 + F | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | set a training-camp rank (`"Invalid Rank Range! [1~5]"`) | H(`0x4007`) b4 + F | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | character lookup / edit | H b3 + F | send | CAPTURE_GATED |
| send | `0x7203` inner `0x4007` | character edit (guard `"character name is under %d bytes"`) | H b3 + F | send | CAPTURE_GATED |
| recv | `0x8007` | result of a `0x4007` edit/lookup (the plugin's main answer) | not decompiled — handler is `&LAB_100018a0` | registered (label declared) | CAPTURE_GATED |
| recv | `0xb411` | answer to the `0x7411` account lookup | not decompiled — handler is `&LAB_10001720` | registered (label declared) | CAPTURE_GATED |
| recv | `0xb203` | generic `0x7203` relay result | not decompiled — handler is `&LAB_10001740` | registered (label declared) | CAPTURE_GATED |

## Request → answer pairing and result codes

| Request | Answer | Notes |
|---|---|---|
| `0x7203` → inner `0x4007` | `0x8007` | `0x4007 + 0x4000 = 0x8007`; `0x4007` is a literal at 20 sites, `0x8007` is the only `0x80xx` slot in the table |
| `0x7411` | `0xb411` | `0x7411 + 0x4000 = 0xb411`; both opcodes are literals and `0x7411` is the only non-`0x7203` send |
| `0x7203` (any) | `0xb203` | the relay envelope's own result |

Result / error codes the export fixes:

* **None on the wire.** All three handlers are unresolved labels, so no result byte, error code or body layout is
  recoverable from this DLL. What the export *does* fix are the texts the plugin would print after a result —
  `"Succeeded To Delete Character"` vs. `"Failed To Execute Query"`,
  `"Failed To Delete Character: %s"`, `"Failed To Edit Character: %s"` — together with the
  per-table delete failures (`"Cannot Delete Guild Master Character"`, `"Failed To Delete From _Char"/_User/
  _DeletedChar/Guild`, `"Failed To Delete Cos Data"`, `"Failed To Delete Inventory Slots"`, `"Unknown Error!"`, `"Not Existing User"`, `"Not Existing Name"`,
  `"Invalid Character Slot"`, `"Character NOT Exists"`). These strings live in functions the
  decompiler emitted as separate helpers (`FUN_100106e0`) rather than inline in the label handlers, so
  which byte selects which text is not visible.
* All validation is local, before sending: `"please type char name or select shard"`, `"character name is under %d bytes"`, `"ItemSerial must be numeric"`, `"Invalid Percentage Value: 0~100"`,
  `"Invalid Current Level!"`, `"Invalid Max Level!"`, `"Current Level must be smaller than Max
  Level!"`, `"Remain Stat Point must be %d!"`, `"[%s] - Not Numeric!"`, `"Invalid Rank Range! [1~5]"`, `"Cannot Delete TrainingCamp Mentor!!"`,
  `"user name is under 128 bytes"`.

## Open questions

1. **Every receive body.** `0x8007`, `0xb203` and `0xb411` are registered to three labels that Ghidra never turned
   into functions (`&LAB_100018a0`, `&LAB_10001740`, `&LAB_10001720`; declared). This DLL therefore has
   **no** recoverable answer layout — not even a result byte. A different export (or a live capture) is required.
2. **The 2–4 selector bytes.** Every `0x4007` message carries two to four one-byte fields between the opcode and the
   payload, and they are the only thing distinguishing ~36 sites that otherwise share a body shape. Only one site
   writes them literally (`0x01`, `0x00`); everywhere else they come from stack slots the
   decompiler did not resolve. They are almost certainly a (page, field, action) triple — the plugin edits about a
   dozen different data areas — but the mapping cannot be read from this export.
3. **Field widths.** `FUN_10010240` copies `DI` bytes and no call site shows the `DI` load, so no
   sent numeric width is fixed except the two raw-written bytes / and the `0x7203`/`0x4007` words.
4. **`FUN_10016350`.** Used, and instead of `FUN_10010240`; it takes its value from a
   register only, so the field it appends (a `u32`? a length-prefixed blob?) has no visible width or type.
5. **Two messages per function.** At and a second `bodyId` append appears after the first message was
   already fully built; either the same message is rebuilt for a second shard (a two-step edit) or the decompiler
   merged two branches. The export does not show a second allocator call in those functions.
6. **`0x7411` reach.** The account lookup is sent through the same `ISMNet` object but with no body id, i.e. it goes
   to the division manager rather than to a shard. Whether the console or the manager answers it (and with what body)
   is not visible because `0xb411` is one of the undecoded labels.
