# SMC console session core (silkroad::smc::Link)

The console end of the SMC <-> GlobalManager session, as implemented by `cpp/include/silkroad/smc/link.h` and `cpp/src/link.cpp` and
`silkroad/net/multipart.{h,cpp}` (the silkroad-net submodule). Evidence: the decompiled retail console and the retail GlobalManager reader, plus
captured session vectors.
HIGH = fixed by a decompiled line (or a captured vector); CAPTURE_GATED = the decompile does not fix it, the best-supported
value is implemented and named here.

## Connect sequence (as implemented)

1. Security handshake, client role: GM `0x5000` hello, console `0x5000` response, GM `0x5000 {10 <8 sig>}` proof, console `0x9000`.
2. Console `0x2001` ident `[u16 len]"ServiceManager"[u8 0]`.
3. GM `0x2001` ident `"GlobalManager"` -> console sends `0x7001` immediately (it does not wait for `0x2005`/`0x6005`).
4. GM `0x600D`-wrapped `0x2005`, `0x6005` (delivered to `On` handlers), then `0xB001`.
5. After login: `0x2002` keep-alive when idle, plugin traffic, `0x7203` shard relay.

## Facts

| # | Fact | Level | Evidence |
|---|------|-------|----------|
| a1 | Keep-alive opcode is `0x2002`, EMPTY body (the builder appends nothing between alloc and send) | HIGH (threshold, opcode, empty body); the timer linkage (`fptc_00423510` -> FUN_00423b80) is INFERRED, not shown by the export | `SMC.exe.c:27454-27494` FUN_00423b80 (the periodic timer callback; `0x2002` set at `:27480`) |
| a2 | It is sent only when `now - last_tick > 4999` (>= 5000 ms) | HIGH | `SMC.exe.c:27477` (`4999 < DVar6 - iVar5`), then the tick is refreshed (`:27483-27487`) |
| a3 | The idle tick is refreshed by the console's send wrapper FUN_00422fc0 (it calls vtbl+0x20, the tick setter FUN_00423130) and by the keep-alive itself; the ident, `0x7001`, `0x7203` and `0x7204` go straight to the net engine (vtbl+0x50/+0x4c) and do NOT refresh it. `Link::Send` (plugin traffic) refreshes; `SendToShard`, the ident and the login do not | HIGH | wrapper `SMC.exe.c:26935-26949`; relay `:26954-26985` (no +0x20 call); tick setter `:26988`; keep-alive refresh `:27485` |
| a4 | The timer period is 1666 ms (`timeSetEvent(0x682, 1000,...)`), same callback also emits `0x7204` each tick (concurrent-user poll; a plugin concern, not session core) | HIGH | `SMC.exe.c:27325-27327`, `:27458-27470` |
| a5 | An earlier reading, derived from managed code only, held that the console never sends a keep-alive and sends no `0x2001`. The decompile contradicts both: `0x2002` exists (a1), and the `0x2001` ident is sent (FUN_00423770, `SMC.exe.c:27318`) | HIGH | `SMC.exe.c:27286-27333` |
| a6 | Console ident body = `[u16 len][name][u8 0]`; the u8 is the cleared low byte of the stack local appended after the string | CAPTURE_GATED (the append width is a dropped register; layout matches the existing client ident `{09 00 SR_Client 00}` sent by the game client; name `ServiceManager`: the string pointer is dropped by the decompiler) | `SMC.exe.c:27315-27322` |
| b1 | `0x7001` body = `[u16 len][user][u16 len][pw][u16 len][third]` then a 4-byte field | HIGH | writer `SMC.exe.c:27420-27426` (three FUN_00403a70 string appends, then FUN_00402960); reader GM sub_443540 `GlobalManager.exe.bn.c:89603-89609` (three sub_411cc0 string reads), `:89649` (sub_411030 u32 read) |
| b2 | The 4-byte field is a u32 with value `0x18`, read by sub_411030 (u32) and compared to `0x18` | HIGH (reader), CAPTURE_GATED (writer width: the decompiler drops the length register of FUN_00402960; `18 00 00 00` is what the reader accepts) | `GlobalManager.exe.bn.c:89649-89656` (`var_c == 0x18`) |
| b3 | The `+0x103c`/`+0x103e` "version fields" of the brief are the message READ CURSOR and END, not version fields. GM test `+0x103e == +0x103c` after the three strings = "no bytes left" = refusal `{02}` | HIGH | `GlobalManager.exe.bn.c:89613-89630` |
| b4 | The user string is sent as typed; the password string is MD5 lowercase hex (`"%02x"` x16) of the typed password | HIGH | hash `SMC.exe.c:42279-42310` FUN_00438a30; use `SMC.exe.c:26015-26023` (FUN_00438a10 -> FUN_00438a20 -> strcpy to the credential globals) |
| b5 | Third string = MD5 hex of `""` (`d41d8cd98f00b204e9800998ecf8427e`) | CAPTURE_GATED | second FUN_00438a10 call `SMC.exe.c:26023`; its input is not visible in the export. The GM passes it to `_CertifyUser` as `@szSSNumber` |
| b6 | Credential buffers are `0x104` bytes (`strcpy_s(.., 0x104,..)`), so user/pass longer than 259 chars cannot be sent | HIGH | `SMC.exe.c:26019-26026` |
| b7 | The console sends `0x7001` when the peer ident name equals `"GlobalManager"` (`CompareStringA == 2`); any other peer is closed | HIGH | `SMC.exe.c:27369-27447` (name compare `:27416`) FUN_00423960 |
| b8 | `0xB001` success: first body byte `01`. Refusals: `{02}` no version field/version, `{02 02}` JID 0 bad credentials, `{02 03}` SQL failure; not captured from a retail server: `{02 01}` version u32 mismatch, `{02 04}` SMC_Login permission refused | HIGH (`{02}`,`{02 02}`,`{02 03}` retail), unconfirmed for the other two | `GlobalManager.exe.bn.c:89613-89618` (`{02}`) |
| b9 | Mapping: `{02}`->Version, `{02 01}`->Version, `{02 02}`->BadCredentials, `{02 03}`->DbError, `{02 04}`->BadCredentials, anything else starting `02`->BadCredentials | implementation choice | `cpp/src/link.cpp` MapRefusal |
| c1 | Shard relay: opcode `0x7203`, body `[u16 target body id][u16 inner opcode][inner payload]`, payload = the inner message's remaining bytes. The GM reads two u16 (`var_8` target, `var_c` opcode), builds the forwarded frame with opcode `var_c` and the rest of the body verbatim, and routes to body `var_8` | HIGH | GM sub_446770 `GlobalManager.exe.bn.c:92159-92215` (reads `:92164-92180`, forward `:92189-92200`); console writer `SMC.exe.c:26954-26985` FUN_00423020 (`0x7203` at `:26976`) |
| c2 | The first u16 is a ServerBody id (the console resolves shard -> ShardManager body before sending); `Link::SendToShard` takes the body id, the plugin layer resolves it | HIGH (GM routes on it as a body id), CAPTURE_GATED (the console's shard->body lookup table, FUN_00408670/FUN_00407a40) | `SMC.exe.c:26960-26975`, `GlobalManager.exe.bn.c:92200` |
| c3 | Relay failure: GM answers `0xB203 {02, u16 target, u16 opcode}` when it cannot dispatch | HIGH | `GlobalManager.exe.bn.c:92210-92216` (`0xb203` at `:92210`, then 1 + 2 + 2 byte appends) |
| c4 | Relay reply: the console treats `0xB203 {u8 result, u16 inner opcode, payload}` with result != 2 as the module's reply, rewrites the message opcode to the inner opcode and re-posts it; result 2 is the failure above (logged "shard startup server msg failed : server_id[%d] msg_id[0x%X]") and stays 0xB203. `Link` does the same: a reply reaches `On(inner opcode)` with the payload only | HIGH (console side), CAPTURE_GATED (the GM's success-path producer, relay context sub_424d80, was not recovered; the values of `result` for success) | `SMC.exe.c:27596-27651` FUN_00423ee0; massive variant `:27584` (`-0x4dfd` = 0xB203) |
| d2 | The console holds ONE in-progress message (a single `this+0x40050` slot), so parts of different messages do not interleave; ordinary frames may | HIGH | `SMC.exe.c:27572-27589` |
| d3 | Data chunk size is the producer's choice (retail GM 4090) | HIGH | measured live against the retail GlobalManager |
| d4 | `Multipart` caps: 4096 chunks, 16 MiB (defensive, not retail) | implementation choice | `silkroad/net/multipart.h` (silkroad-net) |
| e1 | Whether the console ever sets the `0x8000` encrypted flag on frames it sends | CAPTURE_GATED | a retail GlobalManager accepts plain count/CRC frames (live runs); `Link` accepts flagged frames from the GM (Blowfish via the negotiated session) but always sends plain |
| e2 | `0x2005`/`0x6005` bodies are not interpreted by `Link`; they go to `On` handlers (the server-architecture plugin layer) | n/a | |

Retail only takes the keep-alive branch while its connected flag is set (read via vtbl+0x1c just above `:27477`,
set by vtbl+0x18(1) right after the `0x7001` send, `:27428`). `Link` matches: no `0x2002` before the `0x7001` has gone
out, and its idle clock starts at that send (the only place the idle clock is touched by a non-`Send` frame).

## f. Session messages after login (settled 2026-12-12)

| # | Fact | Level | Evidence |
|---|------|-------|----------|
| f1 | After a successful `0xB001` (first byte not 2) the console reads two more bytes, then sends an EMPTY `0x7002` (straight to the net engine, no idle refresh). `Link::Login` does the same (`Options::request_architecture`) | HIGH | `SMC.exe.c:27496-27517` FUN_00423c80; image `0x423d54` `mov word [eax], 0x7002` |
| f2 | `0xB002` = nine lists, each `{ [u8 01][record] }* [u8 00]`; record sizes `0x41, 0x41, 0x123, 0x122, 6, 0x22f, 0x47, 0x28, 0x11`. List 5 is the shard list: record `+0` u16 shard id, `+0x22d` u16 online users. The other record contents stay raw | HIGH (sizes, order, framing: reader and the GlobalManager writer agree); field meaning of the other lists CAPTURE_GATED | reader `SMC.exe.c:6208-6330` FUN_00405910; writer `GlobalManager.exe.bn.c:89785-89990` sub_443a40 (nine loops); shard fields `GlobalManager.exe.bn.c:2210` sub_4029b0 |
| f3 | `0x7204` = empty body, sent by the console on every timer tick (1666 ms), also before the keep-alive branch. `session users` sends it once | HIGH | `SMC.exe.c:27454-27470` FUN_00423b80 (`0x7204` at `:27466`); image `0x423b9f` |
| f4 | `0xB204` body `[u8 b0][u32 total][u32 second][u32 third][u8 n] n*([u16 shard id][u16 users])`. The console writes `ConcurrentUser_[y-m-d].txt` (`%d-%d-%d\t%02d:%02d:%02d\t%d\t%d\t%d\t%d`) from it when the Detail_Statistics plugin is present, at most once a minute. Meaning of `b0`, `second`, `third` is CAPTURE_GATED (the GlobalManager clears `second` when the day changes) | HIGH (layout: writer and reader agree; the 18-byte capture and the live answer decode with it) | reader `SMC.exe.c:7571-7740` FUN_00407c90 (dispatched at `:3597`); writer `GlobalManager.exe.bn.c:92346-92378` sub_446c20 + `:2210` sub_4029b0 |
| f5 | `0x2007` is NOT a wire message. It is a local message the console's timer callback posts to its own queue (`push 0x2007` at image `0x42351c`, posted through the app object `DAT_004ed000`, not the net object `DAT_004ed008`). The GlobalManager has its own internal `0x2007` timer handler (`GlobalManager.exe.bn.c:183139`, sent at `:183293`) which never leaves the process | HIGH (no `0x2007` frame is built on any net object) | image `0x423510`-`0x423547` |

Live (2026-12-12, test server, retail GlobalManager): `session users` and `session architecture` were answered and
parsed strictly (accepted by retail server): `0xB204` = leading byte 22, three zero counters, one shard (id 3, 0 users);
`0xB002` = lists of 17, 47, 1, 1, 1, 1, 2, 9, 11 records, shard id 3.

## Not in the core (recorded for the plugin tasks)

`0x7003` catalog request after login, `0x7005`/`0x7009`/`0x7012` sweeps (`cpp/include/silkroad/smc/plugins/server_control.h`).
