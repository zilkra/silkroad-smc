# Status of every operation

One row per plugin operation. The state column is exactly one of:

- **accepted by retail server (date)**: our request was sent to a retail 1.188 test server on that date and
  the server answered it as the plugin expects.
- **layout from the binaries, not run live**: the message layout is read from the retail binaries and
  checked against them, but it has not been sent to a retail server.
- **unconfirmed**: a field width or meaning is not settled by the binaries, or the request
  got no answer or an error from the test server, or it was only sent for a target that does not exist (for
  example a node id that is not in the cluster). Treat these verbs as unconfirmed and try them on a test
  server first.
- **no wire message**: the plugin or the function sends nothing to the server.

When a note was unclear the weaker state was used. Verbs marked `write` in [usage.md](usage.md) need `--yes`.
Details and sources for each plugin are in [docs/plugins](plugins), and the session core is in
[console-session.md](console-session.md).

The retail test server answers only the plugins that its own GlobalManager and ShardManager handle. A request
with no answer there is not proof that the layout is wrong; it is not proof that it is right either.

| Plugin | Operation | Opcodes | Verb | State |
|---|---|---|---|---|
| session | log in | `0x2001`, `0x7001`, `0xB001` | (every command) | accepted by retail server (2026-12-12) |
| session | keep-alive | `0x2002` | (every command) | layout from the binaries, not run live |
| session | concurrent users | `0x7204`, `0xB204` | `session users` | accepted by retail server (2026-12-12) |
| session | server architecture | `0x7002`, `0xB002` | `session architecture` | accepted by retail server (2026-12-12) |
| session | list the server processes | `0x7002`, `0xB002` | `session servers` | layout from the binaries, not run live (the answer itself is accepted, see the row above) |
| session | relay a request to one shard | `0x7203`, `0xB203` | (used by the shard verbs) | accepted by retail server (2026-12-11) |
| session | connection check | none after the login | `session ping` | no wire message |
| CAS | character lookup by name | `0x7203` inner `0x4009`, answer `0x8009` | `cas char` | accepted by retail server (2026-12-11) |
| CAS | character lookup with a flag | `0x7203` inner `0x400A`, answer `0x800A` | `cas char-flag` | accepted by retail server (2026-12-11) |
| CAS | GM call events | `0x3415`, `0x3417` (pushed) | `cas events` | accepted by retail server (2026-12-11) |
| CAS | chat log of a GM call | `0x7418`, `0xB418` | `cas chat-log` | unconfirmed |
| CAS | search | `0x7419`, `0xB419` | `cas search` | unconfirmed |
| CAS | query search | `0x741B`, `0xB41B` | `cas query` | unconfirmed |
| CAS | statistics | `0x741A`, `0xB41A` | `cas stats` | unconfirmed |
| CAS | list | `0x7413`, `0xB413` | `cas list` | unconfirmed |
| CAS | chat session (invite, close, chat line) | `0x7416`, `0xB416` | `cas chat` (write) | unconfirmed |
| CAS | item action | `0x3414` (multipart) | `cas action`, `cas action-flag`, `cas action-3text`, `cas action-2text` (write) | unconfirmed |
| ConcurrentUserLog | concurrent-user log | `0x7412`, `0xB412` | `concurrent-user-log log` | accepted by retail server (2026-12-11) |
| IPBlock | login IP ranges | none | none | no wire message |
| ModulePatch | list module versions | `0x7003`, `0xB003` | `module-patch versions` | layout from the binaries, not run live |
| ModulePatch | upload a patch | `0x7100`, `0xB100`, `0x7104`, `0xB104`, `0x3101`, `0x3102`, `0x6004`, `0xA004` | `module-patch upload` (write) | unconfirmed |
| Notice | list notices | `0x7206`, `0xB206` | `notice list` | accepted by retail server (2026-12-11) |
| Notice | add a notice | `0x7207`, `0xB207` | `notice add` (write) | accepted by retail server (2026-12-11) |
| Notice | edit a notice | `0x7209`, `0xB209` | `notice edit` (write) | accepted by retail server (2026-12-11) |
| Notice | delete a notice | `0x7208`, `0xB208` | `notice delete` (write) | accepted by retail server (2026-12-11) |
| SR_Notice | send an in-game notice to one shard | `0x7203` inner `0x4004`, answer `0x8004` | `sr-notice send` (write) | accepted by retail server (2026-12-11) |
| SR_Scheduler | schedule definitions of a shard | `0x7203` inner `0x4019`, answer `0x8019` | `sr-scheduler defines` (write) | unconfirmed |
| SR_Scheduler | schedules of one definition | `0x7203` inner `0x401A`, answer `0x801A` | `sr-scheduler schedules` | unconfirmed |
| SR_Scheduler | update a schedule | `0x7203` inner `0x401B`, answer `0x801B` | `sr-scheduler update` (write) | unconfirmed |
| SR_Scheduler | schedule log | `0x7203` inner `0x4020`, answer `0x8020` | `sr-scheduler log` | layout from the binaries, not run live |
| SR_Statistics | report, kinds 1 to 5, 7, 9, 10, 11 | `0x7203` inner `0x4005`, answer `0x8005` | `sr-statistics report` | accepted by retail server (2026-12-11) |
| SR_Statistics | report, kinds 6, 8, 13, 25 | `0x7203` inner `0x4005`, answer `0x8005` | `sr-statistics report` | unconfirmed |
| SR_UserBlock | none (the DLL holds no plugin) | none | none | no wire message |
| SR_UserData | history by item serial | `0x7203` inner `0x4001`, answer `0x8001` | `sr-user-data history` | unconfirmed |
| SR_UserData | character detail page | `0x7203` inner `0x4002`, answer `0x8002` | `sr-user-data detail` | accepted by retail server (2026-12-11); page 1 fields matched to a character row (2026-12-12), other pages are raw bytes |
| SR_UserData | nickname search on a shard | `0x7203` inner `0x4008`, answer `0x8008` | `sr-user-data nick` | accepted by retail server (2026-12-11) |
| SR_UserData | character, guild, item, character item, siege and refresh requests | `0x7203` with an inner opcode you give | `sr-user-data char`, `guild`, `item`, `char-item`, `siege`, `refresh` (write) | unconfirmed |
| SR_UserEdit | account lookup by user name | `0x7411`, `0xB411` | `sr-user-edit account` | unconfirmed |
| SR_UserEdit | character, guild, item and training-camp edits | `0x7203` inner `0x4007`, answer `0x8007` | `sr-user-edit lookup`, `guild`, `delete`, `char-edit`, `item-edit`, `item-delete`, `add-item`, `rename`, `member-nick`, `numeric`, `send` (write) | unconfirmed |
| SR_UserLog | game log | `0x7203` inner `0x4001`, answer `0x8001` | `sr-user-log game` | accepted by retail server (2026-12-12) |
| SR_UserLog | server event log | `0x7203` inner `0x4018`, answer `0x8018` | `sr-user-log event` | accepted by retail server (2026-12-12) |
| SR_UserLog | siege log | `0x7203` inner `0x400E`, answer `0x800E` | `sr-user-log siege` | accepted by retail server (2026-12-12) |
| SR_UserLog | console action log | `0x7404`, `0xB404` | `sr-user-log smlog` | accepted by retail server (2026-12-12) |
| SR_UserLog | cash log | `0x7203` inner `0x400B`, answer `0x800B` | `sr-user-log cash` | unconfirmed |
| SR_UserPunishment | search the user list | `0x7405`, `0xB406` | `sr-user-punishment list` | accepted by retail server (2026-12-12) |
| SR_UserPunishment | punishments of one user | `0x7407`, `0xB407` | `sr-user-punishment punishments` | accepted by retail server (2026-12-12) |
| SR_UserPunishment | register a punishment | `0x600D` inner `0x7408`, answer `0xB408` | `sr-user-punishment register` (write) | accepted by retail server (2026-12-12) |
| SR_UserPunishment | update a punishment | `0x600D` inner `0x7408`, answer `0xB408` | `sr-user-punishment update` (write) | accepted by retail server (2026-12-12) |
| SR_UserPunishment | lift a punishment | `0x600D` inner `0x7408`, answer `0xB408` | `sr-user-punishment lift` (write) | accepted by retail server (2026-12-12) |
| Security | list console users | `0x7400`, `0xB400` | `security query` | layout from the binaries, not run live |
| Security | add, delete, assign, unassign and edit a description | `0x7300`, `0x7301`, `0x7304`, `0x7305`, `0x7307`, answers `0xB300` to `0xB307` | `security add-desc`, `del-desc`, `assign-desc`, `unassign-desc`, `edit-desc` (write) | unconfirmed |
| Security | add, delete and change a console user | `0x7401`, `0x7402`, `0x7403`, answers `0xB401`, `0xB402`, `0xB403` | `security add-user`, `del-user`, `change-user` (write) | unconfirmed |
| Security | descriptions refreshed | `0x3306` (pushed) | none | layout from the binaries, not run live |
| ServerControl | topology | `0x2005` (pushed) | `server-control topology` | accepted by retail server (2026-12-11) |
| ServerControl | faculty poll of a module | `0x7005`, `0xB005` | `server-control faculty` | accepted by retail server (2026-12-11) |
| ServerControl | performance poll of a machine | `0x7009`, `0xB009` | `server-control perf` | accepted by retail server (2026-12-11) |
| ServerControl | shard service types | `0x7012`, `0xB012` | `server-control shard-services` | accepted by retail server (2026-12-11) |
| ServerControl | rename a shard | `0x7010`, `0xB010` | `server-control rename-shard` (write) | accepted by retail server (2026-12-11) |
| ServerControl | set a shard's maximum users | `0x7010`, `0xB010` | `server-control set-max-user` (write) | accepted by retail server (2026-12-11) |
| ServerControl | set a shard's service type | `0x7011`, `0xB011` | `server-control set-service-type` (write) | accepted by retail server (2026-12-11) |
| ServerControl | refresh the article cache | `0x7202`, `0xB202` | `server-control refresh-article` (write) | accepted by retail server (2026-12-11) |
| ServerControl | refresh the franchise IP data | `0x7205`, `0xB205` | `server-control refresh-franchise-ip` (write) | accepted by retail server (2026-12-11) |
| ServerControl | show suspect users of a shard | `0x7203` inner `0x4014`, answer `0x8014` | `server-control suspect-show` | accepted by retail server (2026-12-11) |
| ServerControl | register or unregister suspect users | `0x7203` inner `0x4014`, answer `0x8014` | `server-control suspect-register`, `suspect-unregister` (write) | unconfirmed |
| ServerControl | launch a module | `0x7006`, `0xB006` | `server-control launch` (write) | unconfirmed |
| ServerControl | shut down a module | `0x7007`, `0xB007` | `server-control shutdown` (write) | unconfirmed |
| ServerControl | force a module down | `0x7308`, `0xB308` | `server-control kill` (write) | unconfirmed |
| ServerControl | start or stop a module's service | `0x7008`, `0xB008` | `server-control start-service`, `stop-service` (write) | unconfirmed |
| UserControl | list logged-in users | `0x7200`, `0xB200` | `user-control query` | accepted by retail server (2026-12-12) |
| UserControl | watch user pages and ban results | `0xB200`, `0xB201` (pushed) | `user-control watch` | layout from the binaries, not run live |
| UserControl | ban a logged-in user | `0x7201`, `0xB201` | `user-control ban` (write) | unconfirmed |
| UserStatistics | user-count graph | none | none | no wire message |
