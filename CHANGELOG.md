# Changelog

All notable changes to silkroad-smc are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `server-control monitor` (write, needs `--yes`): a console that stays connected. At connect it sends the plugin-init `0x7012`;
  every 5000 ms it runs the faculty sweep (`0x7005` for the nodes in state 4 or 5, never the GlobalManager, Certification or
  MachineManager) and the performance sweep (`0x7009` for the MachineManagers in state 4 or 5); every 1666 ms it sends the `0x7204`
  status poll, which does not count as activity, so the `0x2002` keep-alive still goes out after 5000 ms of quiet. It follows the
  `0xB002` list and the `0x2005` state pushes and prints each answer and state change as a line. `launch`, `shutdown`, `kill`,
  `start-service`, `stop-service`, `list` and `quit` are read from stdin, and one command watchdog covers them: 10000 ms for
  launch and shutdown, 60000 ms for kill, 1000 ms per node for a service command. A second command for a node is refused while its
  lock is open; the lock ends on the module's answer or when its window elapses. In the library: `Link::SendDirect`,
  `PrepareServiceStartStop`, `SmcCommandWatchdogs::Any`, and the decoders `DecodeFacultyAnswer`, `DecodePerfAnswer`,
  `DecodeCommandAnswer` and `DecodeTopologyStates`.

- A setting for the game build of the server: `Link::Options::target`, `SmcSessionOptions.Target` and `smc --target`. vSRO 1.188
  is the default. iSRO-R is reserved and refused before anything is sent, until its messages are implemented.

- `sr-user-edit`: the lookups of the retail console that were missing. `char-info` (position, PK, occupation, occupation
  nickname, timed jobs, training camp and its members), `characters` (the characters of an account) and `guild-info`. In the
  library: `BuildAccountCharacters` and `BuildGuildData`. As before, the answer is printed as raw bytes.

### Fixed

- `sr-user-data`: page 5 is the quest list of a character and takes a character name. It moved from `guild` to `char`.
- `sr-user-edit account` prints the user's JID, which `rename` needs, instead of raw bytes (`AccountResult` has `jid` / `Jid`).
- `sr-user-data siege`: the server sends an introduction text and one more byte before the member count. The old reader did not
  expect them and misread the rest of the page (`UnionPageResult` has `introduction` / `Introduction` and `introduction_flag` /
  `IntroductionFlag`). It also accepts fewer requesting guilds than the server announces. Not seen on a live server yet.

### Changed

- `sr-user-edit guild` is now `member-nick-lookup`, which is what it reads. The old name still works.
- SR_UserPunishment: the text after the block type is the executor, the staff member who gives the punishment.
  `PunishmentChange::template_text` / `TemplateText` is now `executor` / `Executor`.

## [0.7.1] - 2026-12-13

Every message was checked against the retail machine code, including the ones a retail server had accepted. A server
that answers does not prove that every field means what we called it, and some did not. Update from 0.7.0, and do not use
its `sr-user-edit` and `sr-scheduler update` commands.

### Fixed

- `server-control set-service-type`: hidden and examine were swapped. 1 is examine and 2 is hidden; the words
  `operating`, `examine` and `hidden` are accepted too.
- `concurrent-user-log log`: shard and period were swapped. The answer is decoded into begin, end, shard and users.
- `sr-user-edit`: the reading verbs accepted selector bytes that write, so a lookup could delete a character, and
  `delete` with extra values sent the character stat update. Reading verbs now only read, `delete` only deletes, and the
  item search, item delete and guild edit send what retail sends.
- `sr-scheduler`: `defines` sent bytes retail does not send, and `update` could create or delete. `update` is removed: the
  retail ShardManager acknowledges an update and changes nothing. `schedules` shows the schedule records, and there is a
  `delete`.
- `sr-statistics report`: kinds 4, 7 and 10 asked for the top 4, 7 or 10 instead of the top 100, and kinds 3 and 5 for the
  wrong level steps. Kinds 2 and 4 showed only their first row, and kind 3 showed no dates.
- `server-control launch`, `shutdown`, `kill`, `start-service` and `stop-service` refuse what the retail console refuses,
  for example shutting down the GlobalManager.
- `server-control suspect-show` reported every answer as a failure; `refresh-article` read its result from the wrong byte.
- `notice add`, `edit` and `delete` and the `sr-user-edit` writes exit 1 when the server answers that they failed.
- CAS: `search` and `query` sent their fields in the wrong order, and `events` read the two pushes with each other's parser.
- `sr-user-data`: the history request, the page requests and the siege request sent wrong fields. All its verbs are reads.
- `user-control query`: the row fields were misnamed (what was called an IP address is the login time).
- `sr-user-punishment list` sent a flag the console never sends; `blocked` and `expired` are new.
- A login without the console permission says "access denied" instead of "bad user name or password".

### Removed

- `module-patch upload` is refused: the file transfer step of a patch is not known yet.
- `cas chat-log`: it uploads a conversation and is not a read.
- `sr-user-edit send`, `char-edit`, `item-edit`, `item-delete`, `add-item` and `numeric`: which field of the retail window
  each value goes to is not proven. The library keeps typed builders where the widths are proven.

### Changed (library)

Breaking for code that used these, in C++ and .NET:

- ServerControl: the hidden and examine constants are swapped; `SuspectUserAnswer` has `result` and `command`;
  `ParseArticleAnswer` returns an `ArticleAnswer`.
- ConcurrentUserLog: `BuildGetConcurrentUserLog(shard_id, period, ...)`; the answer is `{shard_id, records}`.
- SR_Scheduler: `BuildScheduleDefineList`, `BuildScheduleCreate(define, ScheduleRecord)`, `BuildScheduleDelete`;
  `BuildScheduleUpdate` is removed; `DefineListResult` has `server_time`; `ScheduleListResult` has the records.
- SR_Statistics: `StatisticsQuery.flag` is removed; new `ReportErrorText` and `DecodeLastLogout`.
- SR_UserEdit: `BuildCharDeleteFull` and `BuildItemEdit` are removed; new `BuildCharStatEdit`, `BuildItemSearch` and
  `BuildItemSearchBySerial`; the lookups refuse a write mode; the answers carry a parsed header.
- SR_UserData: `BuildNameSearch`, `BuildItemSearch` and `BuildCharItemSearch` are removed; `BuildSiegeSearch` and
  `BuildTwoKeyRefresh` no longer take an opcode.
- CAS: new field order of `SearchRequest` and `BuildSearchQuery`; `ParseItemEvent` is now `ParseGmCallEvent`, and
  `ParseItemUpdate` is new.
- UserControl: the `UserRow` fields are `user_id`, `jid`, `client_ip`, `grade`, `content_id`, `shard_id` and `login_time`.
- Session: `LoginError` has `AccessDenied`.

## [0.7.0] - 2026-12-13

### Added

- `smc session servers` lists the server processes with their ids, ports and states, and the body id of each shard. Many commands
  ask for these ids. The libraries have the same list: `Architecture::Servers()` and `Shards()`, and `Architecture.Servers`.
- `docs/library.md`, a guide to the C++ and the .NET library, and `docs/README.md`, an index of the documentation.
- An example program in both languages: `cpp/examples/online_users.cpp` and `dotnet/examples/OnlineUsers`.
- The README has a feature list that shows what a retail server has accepted so far.

### Fixed

- The examples in the README and in `docs/usage.md` used port 15779, which is the game login. The GlobalManager listens on 15880.

### Changed

- The notes say "unconfirmed" where they said `CAPTURE_GATED`, and cite functions instead of line numbers.

## [0.6.0] - 2026-12-13

### Added

- .NET: the messages of SR_UserEdit, SR_Statistics, SR_Scheduler, Security, ServerControl, CAS and ModulePatch. `Silkroad.Smc`
  now covers all 14 plugins. The new seven are tested with shared vectors, not yet against a server.
- 597 shared test vectors for these plugins, read by the C++ and the .NET tests.
- The C++ tests of the login session and of the console.

## [0.5.0] - 2026-12-12

### Changed

- **Breaking:** new folder layout. The C++ code is in `cpp/` (`include/silkroad/smc/`, `src/`, `app/`, `tests/`) next to
  `dotnet/`. Build with `cmake -S cpp -B build`.
- **Breaking:** the C++ namespace is `silkroad::smc`, the headers are included as `"silkroad/smc/link.h"`, and the CMake
  target is `silkroad::smc`. The console and the tests are only built when this is the top-level project.
- **Breaking:** .NET: a user name or password outside ASCII needs `SmcSessionOptions.CredentialEncoding`. It was hashed as
  UTF-8 before, which does not match an account that was created with another code page.
- The library reports through the log hook of silkroad-net. `smc` prints its warnings to stderr.
- `smc` exits with 2 for every wrong argument, also when it finds the mistake after the login.
- silkroad-net is updated to v0.1.1.

### Fixed

- `smc` accepts `--page7` (`sr-user-data char-item`), `--marker` (`sr-user-log game`) and, after `--`, texts that start with
  dashes.
- `smc` refuses a `'` in the arguments of a read command, because the server puts the text in a database command.
- With `--json`, every failure is JSON.
- `launch`, `shutdown`, `kill`, `set-service-type` and `refresh-article` report success only when the server says so.
- `module-patch upload` no longer stops after 10 seconds while the server is still working, and never serves one file under
  the id of another.
- `sr-notice send` says at once when no server has the body id.
- `user-control watch` and `cas events` fail when the connection is lost.
- Control characters above 0x7F in server text are escaped in the plain output.
- An unknown option such as `--pass=...` is named in the error without its value.
- .NET: a cancelled login no longer sends the credentials when the server answers late.
- .NET: `SendAsync` refuses an empty packet, a transport that throws during the login gives `LoginError.Transport`, and
  infinite timeouts work.
- Reconnecting closes the old socket, and closing a connection wakes a waiting read on Linux (silkroad-net).

## [0.4.0] - 2026-12-12

### Added

- .NET: `SmcSession.RequestFromShardAsync` sends a request to a shard's module and waits for the answer. It throws
  `ShardRelayException` at once when the module cannot be reached.
- .NET: `SmcSession.SendMassiveAsync` and `RequestMassiveAsync` send multi-part messages, for example punishments.
- `docs/usage.md` explains the encoding of non-English text and the table the server's ban procedures need.

### Changed

- **Breaking:** the fields of the character page (`sr-user-data detail`, page 1) have their real names in C++, in .NET and
  in the `--json` output: level, experience, gold, skill points, HP, MP, position and others. They were matched to a
  character row of a retail server.
- **Breaking:** .NET builders that take `string` refuse text outside ASCII unless you pass an `Encoding`. They sent UTF-8
  before, which the game client does not read.
- The .NET library has been run against a retail server: the session and all seven plugins.

### Fixed

- The character page reported the experience as the gold. The gold was in a field without a name.

## [0.3.0] - 2026-12-12

### Added

- `Silkroad.Smc`, a .NET library with the console session and the codecs of seven plugins: UserControl, SR_Notice,
  Notice, ConcurrentUserLog, SR_UserPunishment, SR_UserLog and SR_UserData. Its session has been tested in memory
  only, not yet against a running server.
- `vectors/`, plain-text test vectors per game build that the C++ and the .NET tests both read.

### Changed

- Clearer wording about the server side in the notes, the comments and the `module-patch` help text.
- The CMake project version and the .NET library version are 0.3.0.

### Fixed

- `DecodeLogTimestamp` could read outside its buffer when a caller passed a very large offset.

## [0.2.0] - 2026-12-12

### Added

- `smc help` lists every plugin and verb, and `smc <plugin> help` lists the verbs of one plugin. A verb that
  changes server state is marked `(write)`. Neither command connects to a server.
- `smc --version` prints the version.
- `docs/usage.md`: how to connect, every command with its arguments, the `--json` output, exit codes, worked
  examples and safety notes.
- `docs/STATUS.md`: one table with every plugin operation, its opcodes, its verb and how far it is confirmed
  (accepted by a retail server, read from the binaries only, unconfirmed, or no wire message).
- Prebuilt `smc` programs for Windows x64 and Linux x64. The CI workflow packages them on request, and with a
  release tag it attaches them to that release.
- `session users` and `session architecture`: the concurrent-user counts per shard and the server lists the
  GlobalManager sends after login.
- `user-control query` (list logged-in users, `*` for all) and `user-control ban`.
- `sr-user-punishment lift`, and decoding of the punishment records and of the reasons the server gives when a
  punishment cannot be registered.
- `sr-user-log` records decoded for the game log, the server event log, the siege log and the console action log.
- The ModulePatch upload manifest (`0x7100`) in the library.
- The CAS list request (`0x7413`).

### Changed

- The usage line printed on a command-line error now names the program `smc` (it said `SmcConsole`).
- `sr-user-log event`, `sr-user-log siege` and `sr-user-log smlog` send the request layouts the retail server
  accepts. The earlier layouts were wrong.
- `cas stats` sends opcode `0x741A`. It sent a wrong opcode before.
- `silkroad-net` is updated to v0.1.0.
- The CMake project version is 0.2.0.

## [0.1.0] - 2026-12-12

First public release.

### Added

- A C++17 library for the vSRO 1.188 Service Manager (SMC) protocol: packet framing, session security and a
  TCP connector (in the `silkroad-net` submodule), the console link with login and keep-alive, and multipart
  messages.
- A codec and tests for 14 retail plugins: CAS, ConcurrentUserLog, ModulePatch, Notice, SR_Notice,
  SR_Scheduler, SR_Statistics, SR_UserData, SR_UserEdit, SR_UserLog, SR_UserPunishment, Security,
  ServerControl and UserControl.
- Protocol notes for all 17 plugins, including the three that have no wire messages (IPBlock, UserStatistics
  and SR_UserBlock).
- The `smc` command-line program with verbs for 14 plugins. Verbs that change server state need `--yes`.
  The password is read from an environment variable.
- Windows and Linux support.
- A manifest of the retail files by hash, a contribution guide and a manual CI workflow.

[0.7.1]: https://github.com/zilkra/silkroad-smc/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/zilkra/silkroad-smc/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/zilkra/silkroad-smc/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/zilkra/silkroad-smc/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/zilkra/silkroad-smc/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/zilkra/silkroad-smc/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/zilkra/silkroad-smc/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/zilkra/silkroad-smc/releases/tag/v0.1.0
