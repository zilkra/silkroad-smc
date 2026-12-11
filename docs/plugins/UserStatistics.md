# UserStatistics.dll — message inventory

Source: `UserStatistics.dll` (Ghidra export of the retail `SMPlugins\UserStatistics.dll`).
Every line number below was read in that export.

## What the plugin is

UserStatistics is the **user-count graph page**: one line per shard, drawn from a 100 ms timer, with the menu items
`"Start Moniter"`, `"Stop Moniter"`, `"Show All Moniter"`, `"Hide All Moniter"`, `"Show Legend"`, `"Show %s"` and
`"Option"`, the plugin/permission name `"Detail_Statistics"` and the class names
`"CUserStatistics"` / `"UserStatistics"`. It plots *current concurrent users*; it does not collect them.

## Messages

**This plugin sends nothing and handles nothing on the wire.** The evidence, all read in the export:

| Test | Result |
|---|---|
| message-object field access (`+0x1050` opcode, `+0x103c`/`+0x103e` cursors, `+0x104c` limit) | **none** — the strings `0x1050`, `0x103c`, `0x104c` do not occur anywhere in the file |
| `(**(code **)(*net + 8))(opcode)` alloc site, `+0x10` send site, `+0x48`/`+0x4c`/`+0x50` multi-part path | **none** |
| per-opcode handler table (`_memset(… + 0x1f, 0, 0x3fffc)` or any other table clear) | **none** |
| uses of the plugin's `ISMNet` global `_DAT_1003d104` (set) and of the derived object `_DAT_1003d10c` (set) | only those two assignment lines — the interface is stored and never called |

The only `0x300`-range literals are control ids of the graph widget, not opcodes: `(**(code **)(*unaff_ESI + 8))(0x300,
…, puVar6)` creates the "all shards" series and `(**(code **)(*unaff_ESI + 8))(*puVar1 + 0x300, puVar1 + 2,
puVar6)` creates one series per shard id.

## What it reads instead

| Read | Where | What it is |
|---|---|---|
| `(**(code **)(*DAT_1003d100 + 0x34))()` | | the console's list of statistics *monitors*; the head is used to pick the "all shards" series label |
| `(**(code **)(*DAT_1003d100 + 0x18))(shardId)` / `+0x1c` |, called | the **current user count** for one shard (or the first monitor when the series has no shard id) — the returned `int` is converted to `float` for the graph |
| `(**(code **)(*DAT_1003d100 + 0x40))()` | | the module list used to seed one series per shard (each series takes the module's id and its `+2` string as the label) |
| `(**(code **)(*DAT_1003d100 + 0x70))("Detail_Statistics")` | | the console's permission check for this page before the window is created |
| `SetTimer(hwnd, 100, …)` | | the 100 ms repaint/sample timer; the sample callback is `FUN_10001050`, registered per series and |

So the counters it draws come from the console host's own statistics table (the object stored at `DAT_1003d100`, i.e.
`param_1 + 8` of the plugin-create info), which the host fills from the division manager on behalf of other
plugins. Nothing in this DLL is a wire message.

## Open questions

1. **Who fills the counter table.** `DAT_1003d100` slot `+0x18`/`+0x1c` returns a counter per shard, but the producer is
   in the console host, not in this plugin; the export shows only the consumer side. Tracking the producer means
   analysing `SMC.exe.c` (out of scope for this inventory).
2. **`Detail_Statistics` permission string.** The name looks like a console permission/role id rather than a message; it is
   passed to slot `+0x70`, the same slot other plugins use as a lookup.
3. **No `0x3xx` message anywhere.** The plugin's own name in the plugin map lists three "named msgs"; if those exist they
   belong to the console host's statistics plumbing, not to this DLL.
