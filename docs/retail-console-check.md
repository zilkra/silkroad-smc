# Requests compared with the retail console

On 2026-12-14 the retail `SMC.exe` and its plugins were run against a small stand-in for the GlobalManager. The buttons of
each plugin were pressed with made-up values, the same commands were sent with `smc`, and the message bodies were compared.

83 bodies are byte for byte the same. None differ. This proves the layout of a request. It does not prove that a server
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
| SR_UserEdit | account, the stat, item, guild item and member-nick lookups, delete a character | the other edit buttons |
| ModulePatch | module versions | patch upload |
| Security | list users, all five description commands | add, delete and change a user |
| CAS | lookup with a flag, list, search, query search | statistics, item actions, chat |
| ServerControl | faculty, performance, shard services, shard name and user limit, service type, article and franchise refresh | start and stop, launch and shutdown, suspected users |

The console has lookups that `smc` has no command for. All are `0x4007` with mode 0 in SR_UserEdit:

| Tab | Page | Then |
|---|---|---|
| Pos | `0x00` | character name |
| Char Name, "Query User Character" | `0x01` | u32 JID |
| Guild | `0x04` | u8 1 and a character name, or u8 2 and a guild name |
| PK | `0x06` | character name |
| Occupation | `0x07` | character name |
| Char TimedJob | `0x0c` | character name |
| Occupation Nick | `0x0e` | character name |
| TrainingCamp | `0x0f` | character name |
| TrainingCampMember | `0x11` | character name |

`sr-user-edit guild` sends page `0x0d`. In the console that is the Guild Member Nick tab, not the Guild tab.
