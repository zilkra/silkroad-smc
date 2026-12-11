# SR_UserBlock.dll — message inventory

Source: `SR_UserBlock.dll` (Ghidra 12.1.2 export of the retail
`SMPlugins\SR_UserBlock.dll`). Every line number below was read in that export. Cross-check:

## What the plugin is

**Nothing: this DLL contains no plugin.** The export is 13,172 lines of statically linked Visual Studio 2005/2008/2010
CRT (272 functions, all of them `Library Function - Single Match` blocks from onwards: `__security_check_cookie`, `__CRT_INIT@12`, `___DllMainCRTStartup`, `entry`, `_malloc`/`_calloc`/`_strftime_l`/
`__sbh_alloc_block`…) plus four CRT-internal stubs. There is no `CreatePlugin` export, no `sPluginCreateInfo`, no
`CreateWindowExA`, no `SendMessageA`/`GetWindowTextA`, no UI string carrying the DLL's name, and none of the message-
object offsets the other SMC plugins use (`+0x1034` body, `+0x103e` cursor, `+0x1050` opcode, table `+0x7c + opcode*4`,
the `0x3fffc`-byte handler-table memset) appears anywhere in the file. The only user-code functions are:

* `FUN_10002c66` — the whole of `DllMain`: `return 1;`. It is what
  `___DllMainCRTStartup` calls / as "the user's DllMain".
* `FUN_10002c4b` and `FUN_10002aed` — CRT `_DllMain`-time TLS/callback bookkeeping
  (`FUN_10002c4b` only accepts the magic value `-0x1f928c9d`), reached from `FUN_10002c66`'s CRT neighbours, not
  plugin code.
* `FUN_10002aba` — `return;`.
* The only `LoadLibraryA` in the file is the CRT's `"USER32.DLL"` fetch (message-box support), not a
  network or plugin dependency.

The console's loader explains what happens to such a DLL: `SMC.exe.c:3330` enumerates `.\SMPlugins\*.dll`,
permission-checks each one (`"SMC_Plugin_%s"`, denial text `"permission denied, plugin: %s, SecurityDesc: %s"`), `LoadLibraryA` and then `GetProcAddress(hModule,"?CreatePlugin@@YA_NPAUsPluginCreateInfo@@@Z")`
 — and if the export is missing it just `FreeLibrary`s the module again. So `SR_UserBlock.dll`
is loaded and dropped: it never receives an `ISMNet`, never gets a window, and cannot send or handle anything.

## Messages

**This plugin has no wire traffic at all: it sends nothing and handles nothing.**

| Direction | Opcode | Name (descriptive) | Body layout | Export function + line | Confidence |
|---|---|---|---|---|---|
| — | — | *(none)* | — | — | HIGH — absence verified by exhaustive search of the whole export for the framework's allocate/send/handler-register patterns and for every message-object offset used by the sibling plugins (`0x1050`, `0x103e`, `0x1034`, `0x7c`, `0x3fffc`: all zero hits) |

## What it reads instead of the wire

Nothing. The DLL has no file, INI, registry or SQL access either, and it has no strings beyond the CRT's diagnostic
texts. Its entire data footprint is the CRT's locale/TLS tables (`DAT_100150d0`, `DAT_100150d4`, `DAT_100150dc`) used by the CRT's per-thread callback machinery.

## Request → answer pairing and result codes

None — no request, no answer, no result code.

## Open questions

1. **Why does retail ship an empty module under a plugin name?** The `SMPlugins` folder is enumerated blindly, and
   this file's `DllMain` is an explicit `return 1`, so it is a deliberate placeholder rather than a
   truncated build. The DLL itself is empty, so there is nothing to reimplement. Whether the
   file ever carried a "user block/ban" UI (its name suggests one) cannot be answered from this export — there is no
   string, no vftable and no code left to inspect.
2. **Is a `d.dll` debug variant expected?** The loader strips a trailing `d` from `…d.dll` names before building the
   permission string (`SMC.exe.c:3361-3370`), which is why the module is still permission-checked as
   `SMC_Plugin_SR_UserBlock`. Nothing else in this export depends on that.
3. **Nothing else.** There is no body layout, no opcode and no handler to report; a "UserBlock" feature would have
   to take its message set from another source, not from this DLL.
