# IPBlock.dll — message inventory

Source: `IPBlock.dll` (Ghidra 12.1.2 export of the retail
`SMPlugins\IPBlock.dll`). Every line number below was read in that export.

## What the plugin is

IPBlock is the console's **"Login IP" tab**: a grid of login-IP ranges with the columns
`IP [Begin]`, `IP [End]`, `Issue Date`, `ISP Name` and `Description` (column titles built at
IPBlock.dll), a range validator (`"Invalid IP Range! Check it!!"`) and an overlap
checker across the existing rows (`"IP Range[%d.%d.%d.%d ~ %d.%d.%d.%d] was Overlapped with
[%d.%d.%d.%d ~ %d.%d.%d.%d]! Check it!!"`). The window class is `CLoginIP`
(`*param_1 = CLoginIP::vftable;`) and its caption is the literal `"Login IP"`.

## Messages

**This plugin has no wire traffic at all: it sends nothing and handles nothing.**

* **No sends.** The export contains no message allocator call on the plugin's network interface
  (no `(**(code **)(*netptr + 8))(opcode)`, no `+0x48`/`+0x4c`/`+0x50` message-manager slots and no
  `+0x10` send) anywhere in the DLL. The only `(**(code **)(*x + 8))(...)` call in the whole file is
  `DName::getString`'s string-chunk vtable call (IPBlock.dll), which is CRT code, not
  networking.
* **No handlers.** The per-opcode handler table is cleared at IPBlock.dll
  (`_memset(param_1 + 0x1f, 0, 0x3fffc)`) and dispatched
  (`handler = *(code**)(param_1 + 0x7c + opcode*4)`, multi-part variant using the inner
  opcode at `+0x1e`), but **no slot is ever written** — the DLL contains no
  `[opcode+0x1f] = &handler` assignment of the kind every other plugin uses. Every arriving message
  therefore hits the `if (pcVar1 == (code *)0x0) return 0;` branch.
* The plugin *is* given the interface: its entry point `CreatePlugin(sPluginCreateInfo *)`
  (IPBlock.dll) saves `*(int **)(param_1 + 4)` (the `ISMNet`) and calls exactly one
  of its slots, `+0x2c` (get the parent/manager object). Nothing else on that object is used.

| Direction | Opcode | Name (descriptive) | Body layout | Export function + line | Confidence |
|---|---|---|---|---|---|
| — | — | *(none)* | — | — | HIGH — absence verified by exhaustive search of the DLL for the framework's send/allocate/handler-register patterns |

## What it reads instead of the wire

* The tab caption and the tab's owner object come from the console: the string at
  `*(int *)(param_1 + 0xc) + 0x210` is copied into the plugin's own state through
  `FUN_10001780` (a `std::string` assign, body at IPBlock.dll FUN_10001780, the `_memcpy_s`) —
  see IPBlock.dll. In other words the "Login IP" page is fed by the console's own
  server/config object, not by an SMC message.
* The list control is a plain Win32 list view (messages `0x1004` LVM_GETITEMCOUNT, `0x1005`, `0x1009`,
  `0x101c`, `0x1036`, `0x1038`, `0x102c`); the plugin reads the
  rows out of it to validate a new range and writes the row text back itself
  (`"%s"` / `"^%d%s"`).
* No file, INI, registry or SQL string exists in the DLL (the only string literals beyond the column
  titles are validation texts and the CRT/MFC baggage).

## Request → answer pairing and result codes

None. There is no request and no answer, so there is no result or error code to decode. The only
failures the plugin can report are local: `"Invalid IP Range! Check it!!"`,
`"… was Overlapped with …"`, `"Too long ISP Name!"`, `"Too long Description!"`,
`"[%s] - Not Numeric!"`.

## Open questions

1. **Where do the Login-IP rows come from?** The plugin both reads and edits them locally, but the
   export contains no persistence and no request. Either the console itself (SMC.exe / another
   plugin) owns the Login-IP message and this DLL is only the editor view, or the data is loaded
   through a host object this export does not resolve. Which other module carries the `_LoginIP`
   traffic was not established.
2. **`CreatePlugin` mode guard.** `if (*(int *)(param_1 + 0x10) == 1) return false;` (IPBlock.dll)
   makes the plugin refuse creation in one host mode. The meaning of `+0x10` (a "resource-only" or
   "language probe" load?) is not visible in this export.
3. **Dead code?** Given (1), it is worth checking a live console whether this DLL is even loaded for
   the "Login IP" tab, since the retail binary shows no messages for it.
