# SMC console session core (silkroad::smc::Link)

The console end of the SMC <-> GlobalManager session, as implemented by `cpp/include/silkroad/smc/link.h` and `cpp/src/link.cpp` and
`silkroad/net/multipart.{h,cpp}` (the silkroad-net submodule). Evidence: the decompiled retail console and the retail GlobalManager reader, plus
captured session vectors.
HIGH = fixed by the retail code or by a captured vector. Unconfirmed = the retail code does not settle it; the best-supported
value is implemented and named here. Functions are cited as in [CONTRIBUTING.md](../CONTRIBUTING.md).

## Connect sequence (as implemented)

1. Security handshake, client role: GM `0x5000` hello, console `0x5000` response, GM `0x5000 {10 <8 sig>}` proof, console `0x9000`.
2. Console `0x2001` ident `[u16 len]"ServiceManager"[u8 0]`.
3. GM `0x2001` ident `"GlobalManager"` -> console sends `0x7001` immediately (it does not wait for `0x2005`/`0x6005`).
4. GM `0x600D`-wrapped `0x2005`, `0x6005` (delivered to `On` handlers), then `0xB001`.
5. After login: `0x2002` keep-alive when idle, plugin traffic, `0x7203` shard relay.

## Facts

| # | Fact | Level | Evidence |
|---|------|-------|----------|
| a1 | Keep-alive opcode is `0x2002`, EMPTY body (the builder appends nothing between alloc and send) | HIGH (threshold, opcode, empty body); the timer linkage (`fptc_00423510` -> FUN_00423b80) is INFERRED, not shown by the export | SMC.exe FUN_00423b80 (the periodic timer callback) |
| a2 | It is sent only when `now - last_tick > 4999` (>= 5000 ms) | HIGH | SMC.exe FUN_00423b80 (`4999 < DVar6 - iVar5`), then the tick is refreshed |
| a3 | The idle tick is refreshed by the console's send wrapper FUN_00422fc0 (it calls vtbl+0x20, the tick setter FUN_00423130) and by the keep-alive itself; the ident, `0x7001`, `0x7203` and `0x7204` go straight to the net engine (vtbl+0x50/+0x4c) and do NOT refresh it. `Link::Send` (plugin traffic) refreshes; `SendToShard`, the ident and the login do not | HIGH | SMC.exe: wrapper FUN_00422fc0; relay FUN_00423020 (no +0x20 call); tick setter FUN_00423130; keep-alive refresh FUN_00423b80 |
| a4 | The timer period is 1666 ms (`timeSetEvent(0x682, 1000,...)`), same callback also emits `0x7204` each tick (concurrent-user poll; a plugin concern, not session core) | HIGH | SMC.exe FUN_00423770 (timer set), FUN_00423b80 (callback) |
| a5 | An earlier reading, derived from managed code only, held that the console never sends a keep-alive and sends no `0x2001`. The decompile contradicts both: `0x2002` exists (a1), and the `0x2001` ident is sent | HIGH | SMC.exe FUN_00423770 |
| a6 | Console ident body = `[u16 len][name][u8 0]`; the u8 is the cleared low byte of the stack local appended after the string | settled: the second append is 1 byte wide and the stack byte is zeroed first (`mov edi, 1` before the call at 0x423845) | SMC.exe FUN_00423770 |
| b1 | `0x7001` body = `[u16 len][user][u16 len][pw][u16 len][third]` then a 4-byte field | HIGH | writer SMC.exe FUN_00423960 (three FUN_00403a70 string appends, then FUN_00402960); reader GlobalManager.exe sub_443540 (three sub_411cc0 string reads, one sub_411030 u32 read) |
| b2 | The 4-byte field is a u32 with value `0x18`, read by sub_411030 (u32) and compared to `0x18` | HIGH (reader), unconfirmed (writer width: the decompiler drops the length register of FUN_00402960; `18 00 00 00` is what the reader accepts) | GlobalManager.exe sub_443540 (`var_c == 0x18`) |
| b3 | The message fields `+0x103c`/`+0x103e` are the READ CURSOR and the END, not version fields. GM test `+0x103e == +0x103c` after the three strings = "no bytes left" = refusal `{02}` | HIGH | GlobalManager.exe sub_443540 |
| b4 | The user string is sent as typed; the password string is MD5 lowercase hex (`"%02x"` x16) of the typed password | HIGH | hash SMC.exe FUN_00438a30; use FUN_00421920 (FUN_00438a10 -> FUN_00438a20 -> strcpy to the credential globals) |
| b5 | Third string = MD5 hex of `""` (`d41d8cd98f00b204e9800998ecf8427e`) | unconfirmed | second FUN_00438a10 call in SMC.exe FUN_00421920; its input is not visible in the export. The GM passes it to `_CertifyUser` as `@szSSNumber` |
| b6 | Credential buffers are `0x104` bytes (`strcpy_s(.., 0x104,..)`), so user/pass longer than 259 chars cannot be sent | HIGH | SMC.exe FUN_00421920 |
| b7 | The console sends `0x7001` when the peer ident name equals `"GlobalManager"` ignoring case (`CompareStringA` with NORM_IGNORECASE, result 2 = equal); any other peer is closed | HIGH | SMC.exe FUN_00423960 |
| b8 | `0xB001` success: first body byte `01`, then `[u8 A][u8 B]` and three security lists, each `00 {01 record}* 02` (record sizes 0x121, 0x144, 5; shortest body `01 A B 00 02 00 02 00 02`). `A` is the account's permission class (it is the first argument of the console's permission lookup), `B` is the division number of the GlobalManager. The console reads the lists as its security data; the library ignores everything after the first byte. Refusals: `{02}` (no bytes left), then one byte: `01` wrong version, `02` invalid user info (the account lookup returned 0), `03` server internal error (the query failed), `04` access denied (the account lacks the `SMC_Login` permission) | HIGH (the console's texts and the GlobalManager's writers) | SMC.exe FUN_00423c80; GlobalManager.exe sub_443540 |
| b9 | Mapping: `{02}`->Version, `{02 01}`->Version, `{02 02}`->BadCredentials ("invalid user info"), `{02 03}`->DbError ("server internal error"), `{02 04}`->AccessDenied ("access denied"), anything else starting `02`->BadCredentials. A user with a good password and no console permission is told "access denied", not "bad password" | implementation choice for the names, retail for the meanings | `cpp/src/link.cpp` MapRefusal |
| c1 | Shard relay: opcode `0x7203`, body `[u16 target body id][u16 inner opcode][inner payload]`, payload = the inner message's remaining bytes. The GM reads two u16 (`var_8` target, `var_c` opcode), builds the forwarded frame with opcode `var_c` and the rest of the body verbatim, and routes to body `var_8` | HIGH | GlobalManager.exe sub_446770 (reads, then forwards); console writer SMC.exe FUN_00423020 |
| c2 | The first u16 is a ServerBody id (the console resolves shard -> ShardManager body before sending); `Link::SendToShard` takes the body id, the plugin layer resolves it | HIGH (GM routes on it as a body id), unconfirmed (the console's shard->body lookup table, FUN_00408670/FUN_00407a40) | SMC.exe FUN_00423020, GlobalManager.exe sub_446770 |
| c3 | Relay failure: GM answers `0xB203 {02, u16 target, u16 opcode}` when it cannot dispatch | HIGH | GlobalManager.exe sub_446770 (`0xb203`, then 1 + 2 + 2 byte appends) |
| c4 | Relay reply: the console treats `0xB203 {u8 result, u16 inner opcode, payload}` with result != 2 as the module's reply, rewrites the message opcode to the inner opcode and re-posts it; result 2 is the failure above (logged "shard startup server msg failed : server_id[%d] msg_id[0x%X]") and stays 0xB203. `Link` does the same: a reply reaches `On(inner opcode)` with the payload only | HIGH. The GlobalManager writes `result` = 1 on success. The ShardManager starts its answer with a title text (for example the name of the request); the GlobalManager takes it off for every inner opcode except `0x8004`, so the console never sees it | SMC.exe FUN_00423ee0; massive variant FUN_00423de0 (`-0x4dfd` = 0xB203); GlobalManager.exe sub_446930 |
| d2 | The console holds ONE in-progress message (a single `this+0x40050` slot), so parts of different messages do not interleave; ordinary frames may | HIGH | SMC.exe FUN_00423de0 |
| d3 | Data chunk size is the producer's choice (retail GM 4090) | HIGH | measured live against the retail GlobalManager |
| d4 | `Multipart` caps: 4096 chunks, 16 MiB (defensive, not retail) | implementation choice | `silkroad/net/multipart.h` (silkroad-net) |
| e1 | Whether the console ever sets the `0x8000` encrypted flag on frames it sends | unconfirmed | a retail GlobalManager accepts plain count/CRC frames (live runs); `Link` accepts flagged frames from the GM (Blowfish via the negotiated session) but always sends plain |
| e2 | `0x2005`/`0x6005` bodies are not interpreted by `Link`; they go to `On` handlers (the server-architecture plugin layer) | n/a | |

Retail only takes the keep-alive branch while its connected flag is set (SMC.exe FUN_00423b80 reads it via vtbl+0x1c,
FUN_00423960 sets it via vtbl+0x18(1) right after the `0x7001` send). `Link` matches: no `0x2002` before the `0x7001` has gone
out, and its idle clock starts at that send (the only place the idle clock is touched by a non-`Send` frame).

## f. Session messages after login (settled 2026-12-12)

| # | Fact | Level | Evidence |
|---|------|-------|----------|
| f1 | After a successful `0xB001` (first byte not 2) the console reads two more bytes, then sends an EMPTY `0x7002` (straight to the net engine, no idle refresh). `Link::Login` does the same (`Options::request_architecture`) | HIGH | SMC.exe FUN_00423c80; image `0x423d54` `mov word [eax], 0x7002` |
| f2 | `0xB002` = nine lists, each `{ [u8 01][record] }* [u8 00]`; record sizes `0x41, 0x41, 0x123, 0x122, 6, 0x22f, 0x47, 0x28, 0x11`. List 5 is the shard list: record `+0` u16 shard id, `+0x22d` u16 online users. The other record contents stay raw | HIGH (sizes, order, framing: reader and the GlobalManager writer agree); field meaning of the other lists unconfirmed | reader SMC.exe FUN_00405910; writer GlobalManager.exe sub_443a40 (nine loops); shard fields sub_4029b0 |
| f2a | Shard record: 32-byte name at `+4`, u16 maximum users at `+0x224`, u16 body id of its ShardManager at `+0x226`. The bytes between hold the two database connection strings, so a record must never be printed or logged | HIGH | SR_Notice.dll FUN_10001230 (`+0x226` looks up the process and goes into the `0x7203`); ServerControl.dll FUN_10011f60 (name: `strcpy_s` of 32 bytes to `+4`; maximum users at `+0x224`) |
| f2b | Process record (`0x28`): u16 id, u16 shard at `+4`, u8 program at `+0xa`, u16 certifier at `+0xc`, u16 port at `+0xe`, u32 state at `+0x10`. State 0 and 8 = not running, 4 = standby, 5 = operating. The program names are the first list: u8 number, 64-byte name | HIGH | SMC.exe FUN_00405910 (program number at `+0xa`, looked up in the first list); ServerControl.dll FUN_10007dd0 (certifier and state, `"certifier is not online"`), FUN_10008f40 (shard and state, `"is not Standby and Operating"`); DownloadServer.exe FUN_0040d2f0 (opens its listener on the port) |
| f3 | `0x7204` = empty body, sent by the console on every timer tick (1666 ms), also before the keep-alive branch. `session users` sends it once | HIGH | SMC.exe FUN_00423b80; image `0x423b9f` |
| f4 | `0xB204` body `[u8 b0][u32 total][u32 second][u32 third][u8 n] n*([u16 shard id][u16 users])`. The console writes `ConcurrentUser_[y-m-d].txt` (`%d-%d-%d\t%02d:%02d:%02d\t%d\t%d\t%d\t%d`) from it when the Detail_Statistics plugin is present, at most once a minute. Meaning of `b0`, `second`, `third` is unconfirmed (the GlobalManager clears `second` when the day changes) | HIGH (layout: writer and reader agree; the 18-byte capture and the live answer decode with it) | reader SMC.exe FUN_00407c90; writer GlobalManager.exe sub_446c20 and sub_4029b0 |
| f5 | `0x2007` is NOT a wire message. It is a local message the console's timer callback posts to its own queue (`push 0x2007` at image `0x42351c`, posted through the app object `DAT_004ed000`, not the net object `DAT_004ed008`). The GlobalManager has its own internal `0x2007` timer handler (GlobalManager.exe sub_48d150, sent by sub_48d3f0) which never leaves the process | HIGH (no `0x2007` frame is built on any net object) | image `0x423510`-`0x423547` |

Live (2026-12-12, test server, retail GlobalManager): `session users` and `session architecture` were answered and
parsed strictly (accepted by retail server): `0xB204` = leading byte 22, three zero counters, one shard (id 3, 0 users);
`0xB002` = lists of 17, 47, 1, 1, 1, 1, 2, 9, 11 records, shard id 3.

## Not in the session

`0x7003` catalog request after login, `0x7005`/`0x7009`/`0x7012` sweeps (`cpp/include/silkroad/smc/plugins/server_control.h`).
