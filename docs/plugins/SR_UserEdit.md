# SR_UserEdit.dll: message notes

Source: the retail `SMPlugins\SR_UserEdit.dll` and, for what the shard does with a message, `SR_ShardManager.exe`.
Addresses and function names are those of the retail files, as the disassembly shows them.

The plugin stores the plugin's `ISMNet` and the console's server list. The list slot `+0x24` resolves a shard index to a
record; the record word `+0x226` is the body id written into every `0x7203` relay. Handlers are registered with
`opcode = tableIndex - 0x1c`.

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

Every request is a `0x7203` relay of an inner `0x4007` message to one shard, except the account lookup `0x7411`. The
builders in the library produce the inner packet; `Link::SendToShard` adds the body id.

### The selector bytes (settled)

Every inner `0x4007` body is

`[u16 body id][u16 0x4007][u8 mode][u8 page][u8 sub, only on item pages and on page 4 lookups][payload]`

The shard reads the first body byte in `AQ_CharDataEditor` (`SR_ShardManager.exe FUN_00466630`): **mode 0** runs
`CCharDataSelector` (`FUN_004869b0`), which only reads; **mode 1** runs `CCharDataEditor` (`FUN_00488180`), which runs
the `_Edit*` / `_SMC_*` procedures. Any other value logs "Invalid CharDataEdit Request Message Query Type!!".

All selector bytes are literals in the plugin. The one exception is the item pages: the view combo picks the page
(`FUN_10012810`: inventory 9, avatar inventory 0x13, storage 0xa; guild storage is 0xb).

Pages and the procedure the shard runs for a write (mode 1):

| Page | Write | Procedure |
|---|---|---|
| 0 | position | `_ModifyCharPos` |
| 1 | rename character | `_RenameCharNameByID` |
| 2 | delete character | `_ForceDeleteCharacter` |
| 3 | character stats | `_EditCharStat` |
| 4 | guild stats, guild rename | `_EditGuildStat`, `_RenameGuildName` |
| 6 | PK | `_EditCharPK` |
| 7 | trijob | `_SMC_EDIT_TRIJOB` |
| 9, 0x13 | inventory and avatar items | `_SMC_DEL_ITEM`, `_SMC_ADD_ITEM`, `_SMC_EDIT_ITEM` |
| 0xa | storage items and gold | the same, `_SMC_EDIT_USERGOLD` |
| 0xb | guild storage items and gold | the same, `_SMC_EDIT_GUILDGOLD` |
| 0xc | timed job | `_SMC_DEL_TimedJob` |
| 0xd | guild member nickname | |
| 0xe | trijob nickname | `_SMC_EDIT_TRIJOBNICK` |
| 0xf, 0x10 | training camp edit, delete | `_SMC_EDIT_TRAINING_CAMP`, `_SMC_DEL_TRAINING_CAMP` |
| 0x11, 0x12 | training camp member edit, delete | `_SMC_EDIT_TRAINING_CAMP_MEMBER`, `_SMC_DEL_TRAINING_CAMP_MEMBER` |

Item pages use sub 1 = search by name (mode 0) or delete (mode 1), 2 = add, 3 = search by serial (mode 0) or modify
(mode 1), 4 = gold.

### Requests

Strings are `[u16 len]bytes`. "FUN_" names are `SR_UserEdit.dll` functions.

| Message | Body after the inner opcode | Function | Status |
|---|---|---|---|
| account lookup `0x7411` | string user name; no body id, no inner opcode | `FUN_10015990` | settled |
| character lookup (0, 3) | string name | `FUN_1000edd0` | settled |
| character delete (1, 2) | string name | `FUN_1000f7c0` | settled |
| character stat update (1, 3) | string name, u8 level, u8 highest level, u16 strength, u16 intellect, u16 free stat points, u32 free skill points, u64 gold, u64 experience offset | `FUN_1000f8b0` | settled: the shard passes them in this order to `_EditCharStat` |
| item search by name (0, page, 1) | string character or guild name | `FUN_10012850`, `FUN_1001da30` | settled |
| item search by serial (0, page, 3) | **u64** serial (binary, not text) | `FUN_10012850`, `FUN_1001da30` | settled |
| item delete (1, page, 1) | string OWNER name (not a serial), u8 slot, u32, u64 (guild storage: only the u8 slot) | `FUN_10012ed0`, `FUN_1001e090` | slot settled, u32 and u64 not |
| item modify (1, page, 3) | string owner, 0x143-byte item record | `FUN_100130c0`, `FUN_1001e250` | record not decoded |
| chest gold (1, 0xa, 4), guild gold (1, 0xb, 4) | string owner or guild, u64 new gold | `FUN_100130c0`, `FUN_1001e250` | settled |
| add item (1, page, 2) | string owner, 0x143-byte item record | `FUN_10013490`, `FUN_1001e610` | record not decoded |
| user JID to character list (0, 1) | u32 user JID | `FUN_10015ab0` | settled |
| rename character (1, 1) | u32 user JID, u32 0, u32 character id, string old name, string new name | `FUN_10015d60` | settled |
| PK lookup (0, 6) | string name | `FUN_10016a80` | settled |
| PK update (1, 6) | string name, u8 daily PK, u16 total PK, u32 PK penalty points | `FUN_10016c10` | settled: `_EditCharPK` |
| position lookup (0, 0) | string name | `FUN_10017760` | settled |
| position change (1, 0) | string name, u16 region, f32 x, f32 y, f32 z, u16 | `FUN_100178f0` | settled |
| timed-job lookup (0, 0xc) | string name | `FUN_10018cc0` | settled |
| timed-job delete (1, 0xc, 1) | string name, u32, u8, u32 (the shard uses the first dword) | `FUN_100199e0` | settled |
| trijob lookup (0, 7), update (1, 7) | string name; update: string name, u8, u8, u32, u32, u32 | `FUN_1001bfd0`, `FUN_1001c160` | settled |
| guild lookup (0, 0xd) | string guild name | `FUN_1001f5e0` | settled |
| guild member nickname (1, 0xd) | string guild name, string character name, string new nickname | `FUN_1001fb80` | settled |
| guild lookup by character (0, 4, 1), by guild (0, 4, 2) | string name | `FUN_10021cf0`, `FUN_10021f20` | settled |
| guild edit (1, 4) | string guild name, string new name, u8 level, u32 gathered SP, u32 last crest revision, u32 current crest revision | `FUN_10022120` | settled: `_EditGuildStat`, and `_RenameGuildName` for the new name |
| trijob nickname (0, 0xe), (1, 0xe) | lookup: string name; update: string name, string nickname | `FUN_10030ec0` | settled |
| training camp (0, 0xf), (1, 0xf), (1, 0x10) | lookup: string name; edit: u32 camp id, u8 rank, u32, u32; delete: u32 camp id | `FUN_1002fd70`, `FUN_100300c0`, `FUN_1002ff60` | settled |
| training camp member (0, 0x11), (1, 0x11), (1, 0x12) | lookup: string name; edit: u32 camp id, string member, u32; delete: u32 camp id, string member | `FUN_1002d630`, `FUN_1002de20`, `FUN_1002dc80` | settled |

Details that matter:

- **Character stat update.** `FUN_1000f8b0` is the editor's Update button, not a delete. The shard runs
  `_EditCharStat 'name', %d x6, %I64d x2`, which matches the six integers and two 64-bit numbers. By the order of the
  dialog checks (`FUN_1000f2b0`) the first byte is the current level, the second the maximum level, and the two u64 are
  the gold and the experience offset. Which edit box is which of the three u16 and the u32 is not settled. The library
  has `BuildCharStatEdit` with positional names; the console has no verb for it.
- **Guild edit.** The tail is u8 and three u32. Earlier notes had the third number as a u16. The disassembly
  (`0x100224a8` to `0x100224d1`) loads the width 1, then 4, 4, 4. Which box is which number is not settled.
- **Item delete.** The string is the owner (character or guild) name. The shard runs `_SMC_DEL_ITEM kind, 'owner', slot`
  and uses the slot. The u32 and u64 come from the selected list row; what they are is not settled. The plugin refuses
  slot 0xff (the gold row).
- **Item search by serial.** `FUN_1000ff40` turns the dialog text into a number first; the message carries the binary
  u64.
- **Position change.** The three 4-byte values are floats (the plugin loads them with `fld`).

### Answers

| Opcode | Handler | Layout |
|---|---|---|
| `0x8007` | `FUN_100018a0` | `u8 result`. Result 2: `u8 error code` follows. Otherwise `u8 mode` (0 lookup answer, 1 edit answer), `u8 page`, then the page payload. |
| `0xb411` | `FUN_10015460` | `u8 result`. Result 2: `u8 code` follows (1 "cannot find user", any other "internal error"). Otherwise the user JID (u32, kept at `this+0x8c`). The characters of the user come with a separate `0x8007` answer, page 1. |
| `0xb203` | `0x10001740` | The relay result. The plugin drops the body. The library's `{u8 02, u16 body id, u16 opcode}` reading is the GlobalManager's failure form. |

Error codes of `0x8007` (`FUN_10001760` prints "query error : ..."): 3 invalid operation, 4 cannot find target, 5 invalid
request message, 6 cannot find character, 7 database query failed, 8 invalid session id, 9 invalid overlap id, 12 invalid
storage type, 14 user in game, 15 servers are in standby state; 2, 10, 11 and 13 print "unknown".

The page handlers that read the payload are: page 0 `FUN_10017310` / `FUN_10017470`, 1 `FUN_10015590` /
`FUN_100156a0`, 2 `FUN_1000ea60`, 3 `FUN_1000e6a0` / `FUN_1000ec80`, 4 `FUN_10021680` / `FUN_100218d0`, 6 `FUN_10016670`,
7 `FUN_1001b970`, 9, 0xa and 0x13 `FUN_10011d60`, 0xb `FUN_1001cfd0`, 0xc `FUN_10018e90`, 0xd `FUN_1001ef30`, 0xe
`FUN_10030bb0`, 0xf `FUN_1002fc10`, 0x10 `FUN_10030370`, 0x11 `FUN_1002d490`, 0x12 `FUN_1002e170`. Pages 5 and 8 are
ignored. The payload layouts are not decoded; the library keeps the bytes raw.

## Console verbs

No verb takes selector bytes. Reads are registered as reads; writes need `--yes`.

| Verb | Sends | Kind |
|---|---|---|
| `account <user>` | `0x7411` | read |
| `lookup <body> <char>` | (0, 3) | read |
| `char-info <body> <position\|pk\|occupation\|occupation-nick\|timed-jobs\|training-camp\|training-camp-members> <char>` | (0, 0 / 6 / 7 / 0xe / 0xc / 0xf / 0x11) | read |
| `characters <body> <user-jid>` | (0, 1) | read |
| `guild-info <body> <guild\|character> <name>` | (0, 4, 2 or 1) | read |
| `member-nick-lookup <body> <guild>` (old name: `guild`) | (0, 0xd) | read |
| `item-search <body> <inventory\|avatar\|storage\|guild-storage> <name\|serial> <value>` | (0, 9 / 0x13 / 0xa / 0xb, 1 or 3) | read |
| `delete <body> <char>` | (1, 2) | write |
| `rename <body> <user-jid> <char-id> <old> <new>` | (1, 1) | write |
| `member-nick <body> <guild> <char> <nick>` | (1, 0xd) | write |

A `0x8007` answer with result 2 (and a `0xb411` answer with result 2) is printed as an error and the verb exits with
code 1.

Removed in v0.7.1: `send` and the free `<sel1> <sel2>` arguments of every verb (`lookup <body> 1 2 <name>` deleted a
character); `item-edit` (it was a search, and sent a serial as text); `char-edit`, `item-delete`, `add-item` and `numeric`
(the library still builds these messages, but the meaning of their fields was not settled well enough for a command then);
the hex tail of `delete`, which sent the stat update (1, 3) under the name "delete".

## Not settled

1. The payload layouts of the `0x8007` pages.
2. The u32 and the u64 at the end of the item delete. The shard gives `_SMC_DEL_ITEM` only the owner and the slot.
3. The 0x143-byte item record of item add and modify.
