# SR_UserData.dll — message inventory

Source: `SR_UserData.dll` (Ghidra 12.1.2 export of the retail
`SMPlugins\SR_UserData.dll`). Every line number below was read in that export.

Framework facts used here: entry point `CreatePlugin(sPluginCreateInfo *)` @ SR_UserData.dll stores the
plugin's `ISMNet` (`DAT_100bf3a4 = *(int **)(param_1 + 4)`), the console-side interface
(`DAT_100bf3a0`, the server list) and a manager object; the plugin object is a `CSR_UserData`.
A message keeps its opcode at `+0x1050`, the write cursor/limit at `+0x103e`/`+0x104c`, the body at `+0x1034`, the
length word at `+0x1054` and the read cursor at `+0x103c` (write these fields directly).
`FUN_1000fb10(ptr)` is the raw append (`_memcpy` of `unaff_DI` bytes, cursor bump,
length-word rewrite) — **the width lives in `DI` and this export never shows the `DI` load**;
`FUN_1000fba0()` is the string append (`lstrlenA`, `u16` length, bytes);
`FUN_10037df0(dest,n)` is the read-n-bytes helper and `FUN_1000f5d0(str&)` reads one
`[u16 len][bytes]` string.

**Width legend for the table below.** Every numeric field the plugin *appends* goes through `FUN_1000fb10`, so its
width is not fixed by the export (CAPTURE_GATED) unless the code writes the cursor itself — which happens only in
`FUN_1001c5b0`. Every field the plugin *reads* is fixed, because the reader takes the size as an
argument (`FUN_10037df0(dest,n)`).

## What the plugin is

SR_UserData is the **shard user-data browser**: one window with a search box, a shard picker, and a stack of tab
pages that each load one slice of a player's data from a shard server. The pages visible in the DLL's strings are
the user/character page (guild rank names `"None"/"Trader"/"Robber"/"Hunter"`, career/`"Master"`,
`"Executive"`, `"Member"`, `"Unknown"` guild ranks), the **item list** (`"ItemName"`,
`"ItemSerial"`, `"Count or Durability"`, `"Description"`), the **character item pages**
(`"Equip"`, `"Inventory"`, `"Avatar Inventory"`, `"COS Inventory"`, `"Chest"` — the same four columns), the **item detail** with sockets and reinforcement (`"Socket"`, `"empty socket"`,
`"Upper Reinforce"`, `"%03d - Slot %02d Page %d"`, `"^2(RARE)^0"`), the **bind options**
(`"BindType"`, `"BindOptName"`, `"BindOptLv"`, `"BindOptValue"`), the **guild page**
(`"Level"`, `"Donation Point"`, `"Join Date"`, `"Member Class"`, `"Permission"`, `"GuildNick"`,
`"Foundation Date"`, `"Gathered SP"`, `"Guild [%s] has %d Members, %d Alliance"`), the **union
(alliance)** page (`"Commander"`, `"Vice Commander"`, `"Officer"`), the **rental/COS page**
(`"State"`, `"RentEndTime"`, `"Location"`) and the **gold/item history** (`"Show History by Serial"`, `"Show Detail Information"`, `"Copy to ClipBoard Item-SerialNumber"`, column `"Gold"`). Everything is read-only: the plugin only ever asks the shard server for a page.

## Messages

The handler table is `CSR_UserData`'s, cleared (`_memset(param_1 + 0x1c, 0, 0x3fffc)` — note the base is
`+0x1c`, so **`opcode = tableIndex - 0x1c`**) and dispatched by `FUN_100012b0`-family code
(`handler = *(code**)(param_1 + 0x70 + opcode*4)`) and for a `0x600d` part (inner opcode at `+0x1e`).
Registrations:

| table index | handler | opcode |
|---|---|---|
| `0x801e` | `FUN_10001840` | `0x8002` |
| `0xb21f` | `&LAB_10001dc0` | `0xb203` |
| `0x8024` | `FUN_10001ce0` | `0x8008` |
| `0x8028` | `FUN_10001c10` | `0x800c` |
| `0x802c` | `FUN_10001b30` | `0x8010` |

### Sends — all `0x7203` relays to one shard body

Fourteen allocate/send sites exist (`DAT_100bf3a4` is used only). Every one starts with the same envelope:
`targetBodyId: u16` (the shard record word at `+0x226`, read through `DAT_100bf3a0 + 0x24`), `innerOpcode: u16`,
then the page-specific tail. The inner opcode is written from a stack slot in 10 of the 14 sites and the store is
not in the export; it is a literal in three (`0x4001`, `0x4001`, `0x4002`) and a direct
cursor write in one (`0x4008`).

| Direction | Opcode | Name (descriptive) | Body layout (field: type, in order) | Export function + line | Confidence |
|---|---|---|---|---|---|
| send | `0x7203` inner `0x4001` | character/asset history by serial (from the "Show History by Serial" menu) | `targetBodyId: u16`, `innerOpcode: u16 = 0x4001`, `4: 1 byte`, `0: 1 byte`, then FOUR `[u16 len]bytes` strings (the serial text, `""`, `""`, `"SMC"` built), then `0x32` | `FUN_10010380` @ SR_UserData.dll FUN_10010380 (send) | order read from the appends; CAPTURE_GATED — the `4`/`0`/`0x32` widths and the last field's type. The `%I64d` text is NOT on the wire: it goes to a window control |
| send | `0x7203` inner `0x4001` | same history query, second entry point (character item page) | `targetBodyId: u16`, `innerOpcode: u16 = 0x4001`, `4: 1 byte`, `0: 1 byte`, then four `[u16 len]bytes` strings and `0x32` — the same shape as the row above | `FUN_10013a30` @ SR_UserData.dll FUN_10013a30 (send) | same reading as the row above (`0x4001` literal; strings) |
| send | `0x7203` inner `0x4002` | character detail page ("Show Detail Information") | `targetBodyId: u16`, `innerOpcode: u16 = 0x4002`, `page: 1 byte`, `charName: [u16 len]bytes` (`FUN_1000fba0`), `extra: 4 raw bytes` (`FUN_1000fb10(auStack_4c)`) | `FUN_10017340` @ SR_UserData.dll FUN_1000fba0 (send), reached from the detail menu `"Show Detail Information"` | HIGH on the opcode and the string framing; CAPTURE_GATED on the `page` byte and on `extra`, which is FOUR RAW BYTES (the export appends an `undefined1[4]`, not a second string) |
| send | `0x7203` inner `0x4008` | find a nickname on every shard, mode `1/2/3` | `targetBodyId: u16`, `innerOpcode: u16 = 0x4008` (**direct cursor write**), `mode: 1 byte` (`param_2`), `nickname: [u16 len]bytes` — one message per shard in the console's server list | `FUN_1001c5b0` @ SR_UserData.dll FUN_1001c5b0 (send); called with mode `3`, `2`, `1` | HIGH — this is the only builder whose field widths are written byte-for-byte into the cursor |
| send | `0x7203` inner `(not in export)` | character search by name — user page | `targetBodyId: u16`, `innerOpcode: u16`, `selector: 1 byte`, `charName: [u16 len]bytes`; guard `"please type char name or select shard"`, name length `< 0x21`; afterwards the page's controls `0x414`/`0x3e9`/`0x415` are reset | `FUN_1000e840` @ SR_UserData.dll FUN_1000e840 (send) | CAPTURE_GATED — the inner opcode's store is missing from the export; its width is the 2 bytes the append covers (the same shape as the `0x4007` sites in SR_UserEdit) |
| send | `0x7203` inner `(not in export)` | item search (item page, search box `0x446`) | `targetBodyId: u16`, `innerOpcode: u16`, `selector: 1 byte`, `key: [u16 len]bytes`, then `&stack0xffffffc0` -- the opcode slot -- again, i.e. the inner opcode re-appended as 2 bytes; guard `"please type guild name or select shard"`, key length `< 0x21`; the page's columns are `"ItemName"`/`"ItemSerial"`/`"Count or Durability"`/`"Description"` | `FUN_1000ff00` @ SR_UserData.dll FUN_1000ff00 (send) | CAPTURE_GATED (inner opcode; 2-byte width of the re-appended opcode slot assumed) |
| send | `0x7203` inner `(not in export)` | guild search (guild page) | `targetBodyId: u16`, `innerOpcode: u16`, `1 byte`, `guildName: [u16 len]bytes`; guard `"please type guild name or select shard"`, name length `< 0x21`; resets `0x429`… | `FUN_10012cc0` @ SR_UserData.dll FUN_10012cc0 (send) | CAPTURE_GATED (inner opcode) |
| send | `0x7203` inner `(not in export)` | character item-page search (with a target selector) | `targetBodyId: u16`, `innerOpcode: u16`, `1 byte`, `charName: [u16 len]bytes`, and **only when the page selector is 7** the opcode slot (`&stack0xffffffc0`) re-appended as 2 bytes (`if ((char)((uint)unaff_EDI >> 0x18) == '\a')`); guard `"please type char name or select shard or select target"` | `FUN_100135c0` @ SR_UserData.dll FUN_100135c0 (send) | CAPTURE_GATED (inner opcode, and the selector is only visible as a register byte) |
| send | `0x7203` inner `(not in export)` | character search (second character page) | `targetBodyId: u16`, `innerOpcode: u16`, `1 byte`, `charName: [u16 len]bytes`; guard `"please type char name or select shard"`; resets `0x414`/`0x3e9`/`0x415` | `FUN_10016480` @ SR_UserData.dll FUN_10016480 (send) | CAPTURE_GATED (inner opcode) |
| send | `0x7203` inner `(not in export)` | guild search (second guild page) | `targetBodyId: u16`, `innerOpcode: u16`, `1 byte`, `guildName: [u16 len]bytes`; guard `"please type guild name or select shard"` | `FUN_10018910` @ SR_UserData.dll FUN_10018910 (send) | CAPTURE_GATED (inner opcode) |
| send | `0x7203` inner `(not in export)` | siege-fortress page (NOT a nameless refresh) | `targetBodyId: u16`, `innerOpcode: u16`, `selector: 1 byte`, `value: 8 raw bytes` (no string at all); guards `"Cannot found shard : %d"` and `"please type siege fortress name or select shard"`; the reply resets `0x459`/`0x3e9`/`0x415` | `FUN_10019a90` @ SR_UserData.dll FUN_10019a90 (send) | CAPTURE_GATED — opcode, selector and the eight-byte field's meaning; the field is EIGHT bytes (`auStack_c[8]`), not the four this row had |
| send | `0x7203` inner `(not in export)` | character search (third character page) | `targetBodyId: u16`, `innerOpcode: u16`, `1 byte`, `charName: [u16 len]bytes`; guard `"please type char name or select shard"` | `FUN_1001a1d0` @ SR_UserData.dll FUN_1001a1d0 (send) | CAPTURE_GATED (inner opcode) |
| send | `0x7203` inner `(not in export)` | guild search (third guild page) | `targetBodyId: u16`, `innerOpcode: u16`, `1 byte`, `guildName: [u16 len]bytes`; guard `"please type guild name or select shard"` | `FUN_1001b9f0` @ SR_UserData.dll FUN_1001b9f0 (send) | CAPTURE_GATED (inner opcode) |
| send | `0x7203` inner `(not in export)` | three-combo refresh | `targetBodyId: u16`, `innerOpcode: u16`, `first: 1 byte`, `second: 1 byte` — the opcode is the first append; three `FUN_1003c9e0` combo reads supply the shard and the two bytes | `FUN_1001c000` @ SR_UserData.dll FUN_1003c9e0 (send) | CAPTURE_GATED — opcode and both values |

### Receives

| Direction | Opcode | Name (descriptive) | Body layout (field: type, in order) | Export function + line | Confidence |
|---|---|---|---|---|---|
| recv | `0x8002` | **page-data message**: any page of a shard's user data | `result: u8`; if `result == 2`: `errorCode: u8` and every page is reset; otherwise `page: u8` and the payload belongs to that page — `1` → `FUN_1000ea60` (field list in the next row), `2`/`3`/`4`/`7`/`0xe` → `FUN_10013db0`, `5` → `FUN_10018330`, `6` → `FUN_1001a4c0`, `8` → `FUN_10012180`, `9`/`10` → `FUN_100175e0`, `0xb` → `FUN_100106e0`, `0xc` → `FUN_1001af30`, `0x12` → `FUN_10014820` | handler `FUN_10001840` @ SR_UserData.dll FUN_1000ea60 | HIGH on `result`, `errorCode` and the page selector and on the page→parser mapping (all explicit); CAPTURE_GATED on the payload of every page except page `1` |
| recv | `0x8002`, page `1` | user/character page (the largest page) | `a: u8`, `name: [u16 len]bytes`, `b: [u16 len]bytes`, `c: u8`, `d: u8`, `gold?: 8 bytes`, `e: u32`, `f: u16`, `g: u16`, `h: 8 bytes`, `i: u32`, `j: u16`, `k: u8`, `l: u32`, `m: u32`, `n: [u16 len]bytes`, `o: u16`, `p: u32`, `q: u32`, `r: u32`, `s: u8`, `t: u16`, `u: u32`, `v: [u16 len]bytes`, `w: [u16 len]bytes`, `x: [u16 len]bytes`, `y: u8`, `z: u8`, `aa: u32`, `ab: u32`, `ac: u32` | `FUN_1000ea60` @ SR_UserData.dll FUN_10037df0, reached| HIGH on the sequence and on every width (each is an explicit `FUN_10037df0(dest,n)` argument); CAPTURE_GATED on the meaning of each field — only the strings and the two 8-byte values (printed as `%I64d`) are identified by use |
| recv | `0x8008` | result of a request + nickname page payload | `result: u8`; if `result == 2`: `errorCode: u8` → all pages cleared; otherwise `flag: u8` and then `FUN_1001cd40` reads `shard: u16`, a continuation byte and then, while it is non-zero, a 192-byte record + continuation byte; the record is `[128-byte NUL-terminated name][64-byte NUL-terminated nick]` | handler `FUN_10001ce0` @ SR_UserData.dll FUN_10037df0 | HIGH for the whole layout — every size is an explicit `FUN_10037df0` argument; the record split into 128+64 comes from the two `_strcpy_s` |
| recv | `0x800c` | result of a request + item page payload | `result: u8`; if `result == 2`: `errorCode: u8` and the pages are cleared; otherwise `FUN_1001c140` reads two leading bytes and a continuation byte, then while it is non-zero a 23-byte record + continuation byte | handler `FUN_10001c10` @ SR_UserData.dll FUN_1001c140 | HIGH for the record framing; CAPTURE_GATED on the 23 bytes' content (they feed four list columns) |
| recv | `0x8010` | result of a request + **union (alliance) member list** | `result: u8`; if `result == 2`: `errorCode: u8` and the pages are cleared; otherwise `flag: u8` and if that flag is `1` the union parser runs: `unionName: [u16 len]bytes`, `u16`, `8 bytes` printed `%I64d`, `memberCount: u32`, then per member: `name: [u16 len]bytes`, `rank: u8` (`1` Commander / `2` Vice Commander / `4` Officer / `8` Manufacturer / `0x10` Tamer / `0x20` Engineer / other → `"Unknown"`); after the members `u32 count` and that many `u32` records; then `u8`, `u32 count` and per entry `u8` + `[u16 len]` string; trailing bytes ignored | handler `FUN_10001b30` @ SR_UserData.dll FUN_10019110 → `FUN_10019110` | HIGH on the result bytes and on the union record (all sizes explicit); CAPTURE_GATED on the meaning of the second list and on the per-member tail after the rank byte (nothing is read there) |
| recv | `0xb203` | generic `0x7203` relay result | not decompiled (bare label) | `&LAB_10001dc0` @ SR_UserData.dll LAB_10001dc0 (label declared) | CAPTURE_GATED |

## Request → answer pairing and result codes

| Request | Answer | Notes |
|---|---|---|
| `0x7203` → inner `0x4002` | `0x8002` | `0x4002 + 0x4000 = 0x8002`; both values are literals (and register). This is the natural pair for the page traffic: the request carries a page byte and a name, and `0x8002` answers with `result`, `page` and the page payload |
| `0x7203` → inner `0x4008` | `0x8008` | `0x4008 + 0x4000 = 0x8008`; both values are literal/raw-written |
| `0x7203` → inner `0x400c` | `0x800c` | the answer slot exists but **no send site shows the literal `0x400c`** — pairing is by the `+0x4000` rule only |
| `0x7203` → inner `0x4010` | `0x8010` | same: the answer slot exists and the payload is a union member list, but no send shows `0x4010` |
| `0x7203` → inner `0x4001` | *(none)* | `0x4001` is sent twice and `0x8001` is not in the handler table; only the generic `0xb203` relay result can come back, so the actual data must arrive as one of the registered `0x80xx` messages (or as a push outside the table) |
| `0x7203` (any) | `0xb203` | the relay envelope's own result (undecoded) |

Result / error codes the export fixes:

* The three "operation result" handlers (`0x8008`, `0x800c`, `0x8010`) all read the same first
  byte and compare it with `2`: `2` = failure and is followed by a second byte (`errorCode`) which is *not*
  interpreted — the code only clears every page and returns. Any other value
  is treated as success.
* The union page's rank byte (`0x8010`) is decoded: `1` = `"Commander"`, `2` = `"Vice Commander"`, `4` = `"Officer"`,
  anything else = `"Unknown"`.
* The user page (`0x8002`) checks nothing; it fills the form and formats the two 8-byte values as `%I64d`
   plus the career name (`"None"`/`"Trader"`/`"Robber"`/`"Hunter"`).
* Everything else is a local refusal before sending: `"please type char name or select shard"`, `"please type guild name or select shard"`,
  `"please type char name or select shard or select target"`, `"please type NickName"`,
  `"character name is under %d bytes"`, `"guild name must be under %d bytes"`,
  `"Cannot found shard : %d"`, and the reference-data misses
  `"^2Cannot find item data !!! (Item ID : %d)^0"`,
  `"^2Cannot find item name !!! (Item Code Name : %s)^0"`,
  `"^2Can not find Upper reinforce code name!!! (Item ID : %d)^0"`, `"No Detail Information exists.."`.

## Live check on the retail test server (2026-12-11)

Label: accepted by retail server (the shard on the test server answered; no byte-identical retail capture).


* `0x4001` history by serial is answered by the shard with **`0x8001 {02, 07}`** inside `0xb203` for a serial it does not
  know. The plugin has no `0x8001` handler (open question 3 below), so retail SMC ignores this answer. `smc`
  now waits for it and prints "history request failed, error code 7" instead of timing out.
* `0x4002` page request: page 0 -> `0x8002 {02, 0b}` (error 11), pages 1, 2, 3 -> data for an existing character
  (page 1 = the user/character page, 2 and 3 undecoded payloads of 356 and 2552 bytes).
* `0x4008` nickname modes 1 and 3 -> `0x8008 {02, 07}`, mode 2 -> a list (`test3 : RyuzakiW`...).
* Still CAPTURE_GATED: the meaning of the page 2/3 payloads, of `char` / `guild` / `item` selectors, and the `0x8001` success body.


## Open questions

1. **The inner opcode of 10 of the 14 send sites.** Only `0x4001`, `0x4002` and `0x4008`
    are written literally. Everywhere else the value is appended from a stack slot
   (`&stack0xffffffc0`, `&stack0xffffffbf`, `&stack0xfffffff0`, `&uStack_34`, …) whose store the decompiler dropped,
   so the "search by name" sites cannot be told apart by opcode from this export. A capture of one click per page
   is the only way to fix them.
2. **Append widths.** `FUN_1000fb10` copies `DI` bytes and the export shows no `DI` load at any of
   the ~40 call sites, so all *sent* numeric widths are unknown except in `FUN_1001c5b0`, which writes the cursor
   itself. Reading is unaffected (sizes are arguments).
3. **`0x4001`'s answer.** The history request is sent with `0x4001` but `0x8001` has no handler; the only other
   registered answers are `0x8002`/`0x8008`/`0x800c`/`0x8010`. Either the shard answers with one of those (a
   different message type than the request) or the answer is a push the table does not show.
4. **The `0x8008`/`0x800c` payloads.** Both handlers delegate to parsers (`FUN_1001cd40`,
   `FUN_1001c140`); their field lists are now in the receive table above (record sizes and the
   continuation bytes are explicit `FUN_10037df0` arguments). What the 23-byte item record and the
   128+64 nickname record *mean* is still CAPTURE_GATED.
5. **`0x8002` field meanings.** The field *sizes* are exact, but the plugin only uses the two 8-byte values and the
   strings in an obvious way; the remaining ~20 scalars are written into named edit boxes through the window vtable
   (`+0x1c`/`+0x20`/`+0x28` calls) that the export does not resolve to control ids.
6. **The `page`/selector bytes.** Almost every send carries one byte between the opcode and the string, and one site
   carries a page selector as a register byte only (`unaff_EDI >> 0x18 == 7`). The `0x8002` dispatcher proves
   that this DLL numbers its data pages `1`–`0x12`, so the byte is very likely that page number — but no
   send site shows the two bytes being assigned from the same constant, so the correspondence is inferred, not read.
7. **Pages `2`–`0x12` payloads.** Only page `1` was decoded field by field. The other pages are read by
   `FUN_10013db0`, `FUN_10018330`, `FUN_1001a4c0`, `FUN_10012180`,
   `FUN_100175e0`, `FUN_100106e0`, `FUN_1001af30` and `FUN_10014820` (which
   reads a `u16` first); each of those needs its own read-out before the item, guild, union, rent and history
   pages can be specified. Their row/column headers are known from the UI strings (item list, character
   items, guild, union, rent) but not the byte layout behind them.

## Page 1 fields matched to a database row (live run 2026-12-12)

The letters are the ones of the receive table above; the code uses the names in brackets. The answer for one character was compared with its `_Char` row. Every non-zero value matches one column:

| Field | Column | Field | Column |
|---|---|---|---|
| `name` (ref code) | code name of `RefObjID`, not the character name | `l` / `m` | `HP` / `MP` |
| `c` / `d` | `CurLevel` / `MaxLevel` | `n` | name of the region |
| `gold?` (exp) | **`ExpOffset`**; it was read as gold before | `o` | `LatestRegion` |
| `e` | `SExpOffset` | `p` / `q` / `r` | `PosX` / `PosY` / `PosZ`, as 32-bit floats |
| `f` / `g` | `Strength` / `Intellect` | `v` | `LastLogout` as text |
| `h` (gold) | **`RemainGold`** | `i` / `k` | `RemainSkillPoint` / `RemainHwanCount` |

`j` sits where `RemainStatPoint` belongs, but it was 0 in this row. `a`, `b`, `s`, `t`, `u`, `w` to `ac` are not matched: the
row had only zeros, empty strings or ones to compare.
