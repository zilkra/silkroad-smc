# ModulePatch.dll — message inventory

Source: `ModulePatch.dll` (Ghidra 12.1.2 export of the retail
`SMPlugins\ModulePatch.dll`). Every line number below was read in that export.

Framework facts used here: entry point `CreatePlugin(sPluginCreateInfo *)` at
ModulePatch.dll stores the plugin's `ISMNet` (`DAT_1009ff10 = *(int **)(param_1 + 4)`)
— `(**(code **)(*DAT_1009ff10 + 8))(opcode)` allocates a message, `+0x10` sends it; a message keeps
its opcode at `+0x1050`, the write cursor/limit at `+0x103e`/`+0x104c`, the read cursor at `+0x103c`
and the body at `+0x1034`; `FUN_1001e260(dest,n)` is the read-n-bytes helper (used with 1, 0x14c and
0x226). The per-opcode handler table is cleared (`_memset(puVar1 + 0x1a6, 0, 0x3fffc)`,
`0x1a6*4 = 0x698`) and dispatched
(`handler = *(code**)(param_1 + 0x698 + opcode*4)`), so **`opcode = tableIndex - 0x1a6`**.

## What the plugin is

ModulePatch is the **module patch uploader**: it lists the version of every module in the topology,
"prepares" a patch (which module version it is patching from/to), collects the changed files from a
local directory, compresses them, relays them to the DownloadServer and then records the patch in the
DB, showing transfer progress. The strings show the whole pipeline — `"Patch : %s %d"`, `"start prepare
patch : name : %s content id : %d"`, `"prepare patch completed : module version file count: %d"`, `"all patch data is listed from local disk: directory : %d, file : %d"`,
`"there is no file to upload : patch cancled"`, `"compress : %s\%s.%s"`,
`"start relay patch data to DownloadServer"`, `"relay patch data status : %d - %d"`,
`"start recording patch data to db"`, `"recording patch data status : %d%%"`,
`"patch upload is successfully completed"`, plus the module-name filter
(`"Certification"`, `"GlobalManager"`, `"GatewayServer"`, `"DownloadServer"`, `"FarmManager"`,
`"AgentServer"`, `"MachineManager"`, `"ServiceManager"`).
The window class is `CModulePatchWindow`.

## Messages

| Direction | Opcode | Name (descriptive) | Body layout (field: type, in order) | Export function + line | Confidence |
|---|---|---|---|---|---|
| send | `0x7003` | get module version list (empty body — no append at all between alloc and send) | *(empty)* | `FUN_10001cc0` @ ModulePatch.dll FUN_10005350 (alloc+send); also `FUN_10005350`'s caller path (alloc+send) | HIGH (the export shows no append between alloc and send) |
| send | `0x7104` | start prepare patch | `first byte: u8` (written from `(undefined1)uStack_4`), then `second byte: u8` (from `(undefined1)param_1`) | `FUN_10002fc0` @ ModulePatch.dll FUN_10002fc0 (send) | HIGH on the two 1-byte widths and the byte order of the stores. CAPTURE_GATED on meaning: `FUN_10002fc0` is called with arg1 = the tree node's module key byte and arg2 = the menu choice, and the stored module key `this+0x40ec4` is the byte the 0xb104 handler compares with record `+6` and passes on. The export therefore points at first byte = module key, second byte = menu choice. This is an inference: the stored module key comes from `unaff_retaddr` while the first wire byte comes from `uStack_4`, and the export does not show those two names are the same value. The log before the call (`"start prepare patch : name : %s content id : %d"`) does not settle it either |
| send | `0xa004` | patch-file transfer ack (answer to the server's `0x6004` file request) | `status: u8`. `0` is sent only on the failure paths of `FUN_10005800` (abnormal-file log `"server requested to transfer abnormal file : %d"`, then `FUN_1000fa30` over `0` and send). When its stream succeeds, `FUN_10005800` sends no `0xa004` (`goto LAB_10005964`). `1` is sent from `FUN_10006bd0` (`local_4 = CONCAT31(local_4._1_3_,1)`, sent). | `FUN_10005800` @ ModulePatch.dll FUN_10006bd0 (failure sends); `FUN_10006bd0` | HIGH on the single-byte body and on which function sends which value. CAPTURE_GATED: whether the clone's ack of every served file (`1`, see the verb) has a retail counterpart is unproven, because the success path of `FUN_10005800` sends nothing. Which value means "missing" and which "bad offset" is also unresolved. |
| recv | `0xb003` | module version list | `result: u8` (`2` = error, `"cannot retrieve module version data"`), then `more: u8` and while `more != 0`: `record[0x14c = 332 bytes]` + `more: u8`. Inside the record the plugin uses offset `+6` (module id), `+7` (version, `"%s [%d]"`) and `+0xb` (module name string) | handler `FUN_10002830` @ ModulePatch.dll FUN_1001e260 | HIGH on the field order and on the 1-byte result/flag widths and the 332-byte record size (all explicit `FUN_1001e260` sizes); CAPTURE_GATED on the rest of the 332-byte record |
| send | `0x7100` | patch upload manifest, a `0x600d` massive message (announce `[01][u16 chunks][u16 0x7100]`, then data frames) | `[record 0x14c][u16 n][n * record 0x226]`. The 0x14c record is a copy of the module's current version record with the u32 at `+7` raised by one and the 0x40 bytes at `+0xb` replaced by the patch description (strcpy_s limit 0x40, `+0x4b` = 0). Each 0x226 record: `+0` u32 file id (0,1,2..), `+4` u32 new version, `+8..+0xa` the version record bytes `+4,+5,+6` (`+6` = module id), `+0xb` file name, `+0x10b` directory (`.` for none), `+0x20b` u32 compressed size, `+0x225` u8 = 1 | `FUN_10004580` @ ModulePatch.dll FUN_1001e560 (`FUN_1001e560` sets the opcode: image `0x1001e560` `mov word [eax+0x1e], 0x7100`; appends by `FUN_1001e1c0`; sent by `FUN_1001e3e0`). GM reader `sub_445820` reads 0x14c, 2, then n * 0x226 | HIGH on the layout (writer and reader agree). CAPTURE_GATED: meaning of record bytes `+4,+5` and of `+0x225`. NOT run live: a real upload patches the server |
| recv | `0xb100` | patch upload ack | `result: u8`; `1` logs `"start upload patch data"`, any other value is consumed silently | handler image `0x10005550` (`LAB_10005550`) | HIGH (disassembly) |
| recv | `0xb104` | prepare-patch result | `result: u8`. If `result != 2`: `more: u8` + `n × record[0x14c = 332]`, then `more: u8` + `n × record[0x226 = 550]`, log `"prepare patch completed : module version file count: %d"`. If `result == 2`: `errorCode: u8` with `1` = `"cannot prepare patch : another user patch in progress"`, `2` = `"… front server prepare patch fail"`, `3` = `"… DB error"` | handler `FUN_100031c0` @ ModulePatch.dll FUN_100031c0 | HIGH on the result/error bytes and the record sizes; CAPTURE_GATED on the contents of the two record types |
| recv | `0x3101` | patch progress push (relay / DB phases) | `flags: u8`; if bit0: `phase: u8`, and when `phase == 2` two further values (`"relay patch data status : %d - %d"`), when `phase == 1` the text `"start relay patch data to DownloadServer"`; if bit1: `phase: u8`, `phase == 1` → `"start recording patch data to db"`, `phase == 2` → one value (`"recording patch data status : %d%%"`) | handler `FUN_10005230` @ ModulePatch.dll FUN_1000dba0 | HIGH on the flag byte (1 byte with bit tests) and on every value width: the two `"relay patch data status"` values are read by `FUN_1000dba0`, which reads an `undefined2` and advances the read cursor by 2 → **u16 each**; the percent value is read by `FUN_1000db50`, which reads one `undefined1` → **u8** |
| recv | `0x3102` | patch result push (terminal) | `status: u8` (`1` = `"patch upload is successfully completed"`, which also re-sends `0x7003` to refresh the module list); when `status != 1` a second byte `reason: u8` is read (`FUN_1000db50` reads exactly one byte, body at ModulePatch.dll FUN_10005350) and decoded by the switch : `1` = `"patch failed : relay server offline"`, `2` = `"patch failed : fail to transfer patch data to relay server"`, `3` = `"patch failed : service operating"`, `4` = `"patch failed : recording db failed"` | handler `FUN_10005350` @ ModulePatch.dll FUN_1000db50 | HIGH on both 1-byte fields and on the reason values; the `status` is only ever compared with `1`, so its other values are not enumerable from this export |
| recv | `0x6004` | server asks the console to transfer one patch file | `fileId: u32`, `offset/part: u32`; the plugin looks the file up, builds `…\patch_upload_temp\...` and streams it, replying `0xa004` when the file is abnormal | handler `FUN_10005800` @ ModulePatch.dll FUN_10005800 | HIGH on the two `u32` reads (both are `+4`-wide cursor advances with an explicit body read) |
| recv | `0x1004` | framework message (two `u32` fields) | `a: u32`, `b: u32` — both read and discarded | handler `FUN_100055d0` @ ModulePatch.dll FUN_100055d0 | HIGH on the two `u32` widths; CAPTURE_GATED on meaning (the handler stores neither) |
| recv | `0x1005` | framework message | not decompiled | `&LAB_10005660` @ ModulePatch.dll LAB_10005660 | CAPTURE_GATED |
| recv | `0x1006` | framework message | not decompiled | `&LAB_10005740` @ ModulePatch.dll LAB_10005740 | CAPTURE_GATED |

## Request → answer pairing and result codes

| Request | Answer | Notes |
|---|---|---|
| `0x7003` | `0xb003` | `result` byte `2` = "cannot retrieve module version data"; any other value falls through to the record loop |
| `0x7104` | `0xb104` | `result` byte `2` = failure, then a second byte: `1` another-user-in-progress, `2` front-server-failed, `3` DB error; otherwise two file lists come back. The request's two bytes keep the CAPTURE_GATED meanings above. |
| `0x7100` | `0xb100` | the request is built in `FUN_10004580`; `0xb100` is the one-byte start ack |
| — | `0x3101` | unsolicited progress push: flag bits 1 = relay phase, 2 = DB-record phase. Other flag bits and trailing bytes are never read by retail, so the clone ignores them. |
| — | `0x3102` | unsolicited terminal push: `status` byte `1` = success, otherwise a `reason` byte — `1` relay server offline, `2` transfer to relay failed, `3` service operating, `4` recording db failed |
| `0x6004` (server → console) | `0xa004` | the file pull is answered by `FUN_10005800`, which sends `0xa004` only on its failure paths (status `0`) and sends nothing when the stream succeeds; status `1` comes from `FUN_10006bd0`. The clone acks a served file with `1` (CAPTURE_GATED). |

Extra result text that the export ties to the 0xb104 family but not to a specific byte:
`"cannot prepare patch : %d:%s is offline"` (printed by the *sender* `FUN_10002fc0` when the
target module is not in the console's server list), `"invalid module version : %d, %s"`,
`"cannot process patch : there is no initial version"`, `"cannot process patch : need patch
description"`, `"cannot process patch : there is no file to upload"`.

## Open questions

1. **`0x7104` byte meanings (CAPTURE_GATED).** The wire order is first byte = `uStack_4`, second = `param_1`. The call site passes the tree node's module key as arg1 and the menu choice as arg2,
   and the 0xb104 handler compares the stored module key with record `+6`. Together these suggest first
   byte = module key, second byte = menu choice, the reverse of the earlier `<content id> <module id>` reading.
   It is not proven: the stored value and the sent value have different decompiler names. A server-side reader
   takes `[ContentID][ModuleID]`; that disagreement is not resolved here. Needs a capture.
2. **`0xa004` status values.** `0` is the value on `FUN_10005800`'s failure paths and `1` is the value sent by
   `FUN_10006bd0`. The export never compares them, so their semantics are unknown. Whether a served file is acked at
   all is also unproven, since `FUN_10005800`'s success path sends nothing (`goto LAB_10005964`).
3. **`0xb003`/`0xb104` record contents.** Only offsets `+6`, `+7` and `+0xb` of the 332-byte record are used
    and nothing of the 550-byte record is shown (`FUN_1001e260` copies it whole).
   The 550-byte record *is* readable elsewhere: its `+0x000` file id, `+0x00b` file name and `+0x10b` directory
   match the `0x226` record the DownloadServer queues from its own `0x6305` request and pulls with `0x6004`
   which the GM feeds with raw `_ModuleVersionFile` rows — a cross-plugin
   inference, not a line in this export, so the codec marks those offsets CAPTURE_GATED.
4. **`0xb100` and `0x7100`.** RESOLVED 2026-12-12 (rows above). Original text: A handler exists for `0xb100` but no send with `0x7100` anywhere in the
   export; either the request is built with a computed opcode or `0xb100` is a push.
5. **`0x3101` value widths.** RESOLVED by the helper bodies: `FUN_1000dba0` reads an
   `undefined2` and advances the cursor by 2 (the two "relay patch data status" values are u16 each);
   `FUN_1000db50` reads one `undefined1` (the percent value is u8).
6. **`0x1004`/`0x1005`/`0x1006`.** `0x1004` carries two `u32` that the handler deliberately ignores;
   `0x1005`/`0x1006` are `LAB_` labels that were never decompiled. These look like console-framework traffic
   (the plugin also calls `(**(code **)(*DAT_1009ff0c + 0x48))()` and `+4`/`+0x2c`/`+0x3c` elsewhere,
   i.e. a second, console-side interface `DAT_1009ff0c` stored) rather than shard traffic, but the
   export does not prove which object delivers them.
