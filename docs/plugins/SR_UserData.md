# SR_UserData.dll: message notes

Source: the retail `SMPlugins\SR_UserData.dll` and, for what the shard does with a message, `SR_ShardManager.exe`.
Function names are those of the retail files.

The plugin stores the plugin's `ISMNet`, the console's server list (its slot `+0x24` resolves a shard index to a record;
the record word `+0x226` is the body id written into every `0x7203` relay) and a manager object. `FUN_1000fb10` is the raw
append (the width is in `edi` before the call), `FUN_1000fba0` appends a C string as `[u16 len][bytes]` and `FUN_10011d80`
a `std::string` the same way. `FUN_10037df0(dest, n)` reads n bytes and `FUN_1000f5d0(str&)` one `[u16 len][bytes]` string.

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

### Sends: all `0x7203` relays to one shard body, all reads

Every send starts with `[u16 body id][u16 inner opcode]`. The inner opcode is a literal at every send site. The shard
registers `0x4001`, `0x4002`, `0x4008`, `0x400c` and `0x4010` as selectors (`SR_ShardManager.exe` `FUN_004117a0`,
`FUN_00411960`, `FUN_00411ab0`, `FUN_004119d0`, `FUN_00411880`); nothing in this plugin writes data. The widths below are
the values of `edi` before each append, read from the disassembly.

| Inner opcode | Request | Body after the opcode | Function | Status |
|---|---|---|---|---|
| `0x4001` | history by serial ("Show History by Serial") | u8 4, u8 0, string `"SMC"`, string `""`, string `""`, string serial, u32 `0x32` | `FUN_10010380`, `FUN_10013a30` (identical) | settled |
| `0x4002` | character page 1 | u8 1, string character name | `FUN_1000e840` | settled |
| `0x4002` | guild page 8, 0xc | u8 page, string guild name | `FUN_10012cc0`, `FUN_1001b9f0` | settled |
| `0x4002` | character page 5 (quest list), 6, 9 | u8 page, string character name | `FUN_10018910`, `FUN_1001a1d0`, `FUN_10016480` | settled |
| `0x4002` | "Show Detail Information", page 0xa | u8 0xa, string character name, u32 row data | `FUN_10017340` | settled; the row data is not decoded |
| `0x4002` | guild storage page 0xb | u8 0xb, string guild name, u32 0 | `FUN_1000ff00` | settled |
| `0x4002` | target pages 2, 3, 4, 7, 0xe | u8 page (the item data of the "target" combo, never 0), string character name, and only for page 7 a u32 0 | `FUN_100135c0` | settled |
| `0x4008` | nickname search on every shard | u8 mode, string nickname (written straight into the cursor) | `FUN_1001c5b0` | settled |
| `0x400c` | trijob ranking | u8 and u8 from two combos (the body id comes from a third) | `FUN_1001c000` | settled |
| `0x4010` | fortress / union page | u8 1, u32 item data of the fortress combo (never 0) | `FUN_10019a90` | settled |

Details that matter:

- **History.** The serial is the last of the four strings. Earlier notes had it first and `"SMC"` last, so the shard looked
  up `"SMC"`. The serial is the decimal text of a u64 (`%I64d` of the list row).
- **No trailer on the name pages.** Pages 1, 5, 6, 8, 9, 0xc and 2, 3, 4, 0xe send nothing after the name. A u32 follows
  only on pages 7 (0), 0xa (row data) and 0xb (0). Earlier notes appended four bytes to every page and, for pages 7 and 0xb, the opcode as
  a u16 where retail writes the u32 0 (`0x10010017` to `0x10010027` and `0x100136e4` to `0x100136f7` overwrite the
  opcode slot with 0 and append four bytes).
- **Page 5** is the quest list of a character. Its error text says "please type guild name or select shard", but the name comes
  from the character name box (`0x414`, as on page 1); pages 8 and 0xc read the guild boxes `0x429` and `0x44f`.
- **Page 0xb** carries a guild name, not an item key.
- **Fortress request.** The u8 is the literal 1, the shard's "QueryTarget" (`SR_ShardManager.exe FUN_0047dd80` logs
  "Unknown QueryTarget is Request!!! [%d]" for anything else), then the u32. Earlier notes had eight bytes.
- Local guards: names must be under 0x21 bytes ("character name is under %d bytes"), the guild storage page says
  "guild name must be under %d bytes".

### Receives

| Direction | Opcode | Name (descriptive) | Body layout (field: type, in order) | Function | Confidence |
|---|---|---|---|---|---|
| recv | `0x8002` | **page-data message**: any page of a shard's user data | `result: u8`; if `result == 2`: `errorCode: u8` and every page is reset; otherwise `page: u8` and the payload belongs to that page — `1` → `FUN_1000ea60` (field list in the next row), `2`/`3`/`4`/`7`/`0xe` → `FUN_10013db0`, `5` → `FUN_10018330`, `6` → `FUN_1001a4c0`, `8` → `FUN_10012180`, `9`/`10` → `FUN_100175e0`, `0xb` → `FUN_100106e0`, `0xc` → `FUN_1001af30`, `0x12` → `FUN_10014820` | handler `FUN_10001840` @ SR_UserData.dll FUN_1000ea60 | HIGH on `result`, `errorCode` and the page selector and on the page→parser mapping (all explicit); unconfirmed on the payload of every page except page `1` |
| recv | `0x8002`, page `1` | user/character page (the largest page) | `a: u8`, `name: [u16 len]bytes`, `b: [u16 len]bytes`, `c: u8`, `d: u8`, `gold?: 8 bytes`, `e: u32`, `f: u16`, `g: u16`, `h: 8 bytes`, `i: u32`, `j: u16`, `k: u8`, `l: u32`, `m: u32`, `n: [u16 len]bytes`, `o: u16`, `p: u32`, `q: u32`, `r: u32`, `s: u8`, `t: u16`, `u: u32`, `v: [u16 len]bytes`, `w: [u16 len]bytes`, `x: [u16 len]bytes`, `y: u8`, `z: u8`, `aa: u32`, `ab: u32`, `ac: u32` | `FUN_1000ea60` @ SR_UserData.dll FUN_10037df0, reached| HIGH on the sequence and on every width (each is an explicit `FUN_10037df0(dest,n)` argument); unconfirmed on the meaning of each field — only the strings and the two 8-byte values (printed as `%I64d`) are identified by use |
| recv | `0x8008` | result of a request + nickname page payload | `result: u8`; if `result == 2`: `errorCode: u8` → all pages cleared; otherwise `flag: u8` and then `FUN_1001cd40` reads `shard: u16`, a continuation byte and then, while it is non-zero, a 192-byte record + continuation byte; the record is `[128-byte NUL-terminated name][64-byte NUL-terminated nick]` | handler `FUN_10001ce0` @ SR_UserData.dll FUN_10037df0 | HIGH for the whole layout — every size is an explicit `FUN_10037df0` argument; the record split into 128+64 comes from the two `_strcpy_s` |
| recv | `0x800c` | result of a request + item page payload | `result: u8`; if `result == 2`: `errorCode: u8` and the pages are cleared; otherwise `FUN_1001c140` reads two leading bytes and a continuation byte, then while it is non-zero a 23-byte record + continuation byte | handler `FUN_10001c10` @ SR_UserData.dll FUN_1001c140 | HIGH for the record framing; unconfirmed on the 23 bytes' content (they feed four list columns) |
| recv | `0x8010` | result of a request + **union (alliance) member list** | `result: u8`; if `result == 2`: `errorCode: u8` and the pages are cleared; otherwise `flag: u8` and if that flag is `1` the union parser runs: `guildName: [u16 len]bytes` (the guild that holds the fortress), `u16`, `8 bytes` printed `%I64d`, `introduction: [u16 len]bytes`, `u8`, `memberCount: u32`, then per member: `name: [u16 len]bytes`, `rank: u8` (`1` Commander / `2` Vice Commander / `4` Officer / `8` Manufacturer / `0x10` Tamer / `0x20` Engineer / other → `"Unknown"`); after the members `u32 count` and that many `u32` records; then `u8`, `u32 count` and per entry `u8` + `[u16 len]` string; trailing bytes ignored | handler `FUN_10001b30` @ SR_UserData.dll FUN_10019110 → `FUN_10019110` | HIGH on the result bytes and on the union record (all sizes explicit); unconfirmed on the meaning of the second list and on the per-member tail after the rank byte (nothing is read there) |
| recv | `0xb203` | generic `0x7203` relay result | not decompiled (bare label) | `&LAB_10001dc0` @ SR_UserData.dll LAB_10001dc0 (label declared) | unconfirmed |

## Request and answer pairing

| Request | Answer | Notes |
|---|---|---|
| inner `0x4002` | `0x8002` | `result`, `page` and the page payload |
| inner `0x4008` | `0x8008` | |
| inner `0x400c` | `0x800c` | the trijob ranking |
| inner `0x4010` | `0x8010` | the union and siege page |
| inner `0x4001` | not registered | the shard builds `0x8001` on a parse failure (`FUN_004117a0`); the plugin has no handler. Whether a success comes back as `0x8001` is not settled |
| any | `0xb203` | the relay result; the plugin does not parse it |

Result and error codes:

* The error code after result 2 is printed by `FUN_10001750` as "query error": 2 unknown, 3 invalid operation, 4 cannot find
  target, 5 invalid request message, 6 cannot find character, 7 database query failed, 8 invalid session id, 9 invalid overlap
  id, 12 invalid storage type. Codes 10 and 11 print nothing, so a page 0 request that gets error 11 shows nothing in retail.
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
* Still not settled: the meaning of the page 2/3 payloads and the `0x8001` success body.


## Console verbs

All verbs are reads and need no `--yes`. None takes an opcode or a selector byte; the page is checked against the pages
retail sends.

| Verb | Sends |
|---|---|
| `history <body> <serial>` | `0x4001` |
| `detail <body> <page> <name> [row-data]` | `0x4002`, pages 1 to 12 and 14 (row data only for page 10) |
| `char <body> <1\|6\|9> <name>` | `0x4002` character pages |
| `guild <body> <5\|8\|12> <name>` | `0x4002` guild pages |
| `guild-storage <body> <guild>` | `0x4002` page 11 |
| `char-item <body> <2\|3\|4\|7\|14> <name>` | `0x4002` target pages |
| `nick <body> <mode> <nickname>` | `0x4008` |
| `refresh <body> <first> <second>` | `0x400c` |
| `siege <body> <fortress-id>` | `0x4010` |

Changed in v0.7.1: `char`, `guild`, `item`, `char-item`, `siege` and `refresh` were registered as writes and took an inner
opcode and a selector. `item` is now `guild-storage` (it was the guild storage page, not an item search).

## Open questions

1. The payloads of the `0x8002` pages 2 to 0x12 (only page 1 is decoded). Page 0x12 is not requested by any send site.
2. Whether a successful history comes back as `0x8001`, and its body.
3. What the u32 row data of page 0xa holds.
4. The meaning of the 23-byte item record (`0x800c`), of the nickname record fields and of the `0x8002` page 1 fields not
   listed below. The `0x8010` layout is the one the server writes (`SR_ShardManager.exe` `sub_47dfd0`). The retail plugin is older than
   that server: it does not know the introduction and the byte after it, so it misreads the rest of the page. The server also counts
   every requesting guild in the last list but leaves out the ones it cannot find, so fewer entries than announced is normal.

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
