# Requests compared with the retail console

On 2026-12-14 the retail `SMC.exe` and its plugins were run against a small stand-in for the GlobalManager. The buttons of
each plugin were pressed with made-up values, the same commands were sent with `smc`, and the message bodies were compared.

93 bodies are byte for byte the same. None differ. This proves the layout of a request. It does not prove that a server
accepts it, and it says nothing about answers.

| Plugin | Same bytes | Not compared |
|---|---|---|
| Notice | list, add, edit, delete | |
| SR_Notice | send | |
| SR_Statistics | all 13 reports | |
| UserControl | user query, ban | |
| SR_UserPunishment | user list, punishments, register, update | lift (the console has no button for it) |
| SR_UserLog | game log, server event log, siege log, console action log | game log by item serial and "more", cash log (no tab for it) |
| ConcurrentUserLog | log | |
| SR_Scheduler | definitions, schedules, delete, log, create (library only) | "delete all" and "set all shards" |
| SR_UserData | character and guild pages 1 to 9, 0xb, 0xc and 0xe, nickname search, ranking, siege | history by item serial, page 0xa |
| SR_UserEdit | account, every lookup, delete a character | the other edit buttons |
| ModulePatch | module versions | patch upload |
| Security | list users, all five description commands | add, delete and change a user |
| CAS | lookup with a flag, list, search, query search | statistics, item actions, chat |
| ServerControl | faculty, performance, shard services, shard name and user limit, service type, article and franchise refresh | start and stop, launch and shutdown, suspected users |

The check also found ten lookups that `smc` had no command for. They are in now, and the library builds the same bytes as the
console (the `*_retail_console` cases in `vectors/vsro-1.188/sr_user_edit.txt`). The retail ShardManager has a query for each:

| Console tab | Command | Page | Then | Tables read |
|---|---|---|---|---|
| Pos | `char-info position` | `0x00` | character name | `_Char` |
| Char Name, "Query User Character" | `characters` | `0x01` | u32 JID | `_QueryCharName` |
| Guild, by character | `guild-info character` | `0x04` | u8 1, character name | `_Guild` |
| Guild, by guild | `guild-info guild` | `0x04` | u8 2, guild name | `_Guild` |
| PK | `char-info pk` | `0x06` | character name | `_Char` |
| Occupation | `char-info occupation` | `0x07` | character name | `_CharTrijob` |
| Char TimedJob | `char-info timed-jobs` | `0x0c` | character name | `_TimedJob` |
| Occupation Nick | `char-info occupation-nick` | `0x0e` | character name | `_Char` |
| TrainingCamp | `char-info training-camp` | `0x0f` | character name | `_TrainingCamp` |
| TrainingCampMember | `char-info training-camp-members` | `0x11` | character name | `_TrainingCampMember` |

`sr-user-edit guild` is now `member-nick-lookup`: it sends page `0x0d`, which is the Guild Member Nick tab. The old name still
works.
