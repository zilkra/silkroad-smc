# SR_Scheduler.dll: message inventory

Source: the retail `SMPlugins\SR_Scheduler.dll`, checked against the retail `SR_ShardManager.exe` for what the server writes
and does. Functions are cited as `SR_Scheduler.dll FUN_xxxxxxxx` or `SR_ShardManager.exe FUN_xxxxxxxx`.

## What the plugin is

SR_Scheduler is the shard schedule editor and the schedule log viewer. It has two tab pages, "Schedule Controler" and
"Schedule Log". The first lists the schedule definitions of a shard and, for the selected definition, its schedules; a
dialog (SR_Scheduler.dll FUN_100034e0) creates a schedule. The second lists what ran.

Every request is a `0x7203` relay to one shard's body: `[u16 body id][u16 inner opcode][payload]`. The body id is the shard
record word at `+0x226` (SR_Scheduler.dll FUN_10002f60). The caller sends the inner message with `Link::SendToShard`
(C++) or `SmcSession.RequestFromShardAsync` (.NET). Answers arrive as `0x600d` multi-part messages whose inner opcode is the
`0x80xx` value. The shard registers the four request opcodes in SR_ShardManager.exe FUN_00417280:
`0x4019 -> FUN_004171c0`, `0x401a -> FUN_00417220`, `0x401b -> FUN_00417280`, `0x4020 -> FUN_004178f0`.

## Messages

| Direction | Inner opcode | Layout after the envelope | Function |
|---|---|---|---|
| send | `0x4019` | empty. Asks for the definition list; it reads. | SR_Scheduler.dll LAB_100033c0 |
| send | `0x401a` | `[u32 define index]`, the index of a `0x8019` row | SR_Scheduler.dll FUN_10003440 |
| send | `0x401b` | `[u8 action][u32 define index][u32 schedule index][0x913 record]`, 0x91c bytes | FUN_10002fa0 (create), FUN_10003c60 (delete), FUN_10003060 (update) |
| send | `0x4020` | `[u16 len]begin [u16 len]end`, both `YYYY-MM-DD hh:mm:ss` | SR_Scheduler.dll FUN_10007020 |
| recv | `0x8019` | `[u8 result][u32 shard time][u8 more]`, then per row `[u32 index][char name[124]][char description[2000]][u8 more]` | SR_Scheduler.dll FUN_10003d80 |
| recv | `0x801a` | `[u8 result][u8 more]`, then per row `[0x913 record][u8 more]` | SR_Scheduler.dll FUN_10003f50 |
| recv | `0x801b` | `[u8 result][u8 action][u32 define index][u32 schedule index][0x913 record]` | SR_Scheduler.dll LAB_100042f0 |
| recv | `0x8020` | `[u8 result][u8 more]`, then per row `[u32 log index][str server type][u32 server body id][str define name][u32 schedule index][str occurrence type][16 bytes time][u8 more]` | SR_Scheduler.dll FUN_10007450 |

`str` is `[u16 len][bytes]`. Request and answer pairs: `0x4019 -> 0x8019`, `0x401a -> 0x801a`, `0x401b -> 0x801b`,
`0x4020 -> 0x8020`.

### 0x4019 is a read

SR_Scheduler.dll LAB_100033c0 (the refresh button and the list selection) allocates `0x7203`, appends the body id and
`0x4019`, sends, and clears two list controls. It appends nothing else. SR_ShardManager.exe FUN_004171c0 reads nothing from
the request and answers with `SELECT * FROM _RefScheduleDefine` (FUN_004721b0). An earlier version of this library sent
four `u32` after the opcode and called the message "create"; the shard ignores them.

### 0x8019: the u32 is the shard's clock

The server writes `[u8 1]` and then `_time32(0)` (SR_ShardManager.exe FUN_004721b0). The console passes the value through
SR_Scheduler.dll FUN_10014ad0 and FUN_10014e40 into its two "Current Time" pickers (FUN_10003d80). It is seconds since 1970 (UTC),
not a count. The result byte is not compared by the console.

### 0x401b: create, delete, and the update that does nothing

The first byte is the action:

| Action | Sent by | Define index | Schedule index | Record | What the shard does |
|---|---|---|---|---|---|
| 0 create | SR_Scheduler.dll FUN_10002fa0 | the selected definition | 0 | the new schedule | runs `EXEC _InsertSchedule ...` and puts the new number into the answer |
| 1 delete | SR_Scheduler.dll FUN_10003c60 (after a yes/no box) | the selected definition | the selected schedule | 0x913 zero bytes | runs `DELETE FROM _Schedule WHERE ScheduleIdx = <schedule index>` |
| 2 update | SR_Scheduler.dll FUN_10003060 | 0 | the selected schedule | the edited record | nothing |

SR_ShardManager.exe FUN_004729a0 reads `[u8][u32][u32][0x913]`. It tests the action byte against 0 and 1 only
(machine code at 0x472a93 and 0x472c8f). For any other value, including the console's update, it runs no SQL, reports success
and echoes the request. So on the retail 1.188 shard the console's "update" does nothing, and this library has no builder for it.
The same function sets the message state to 7 when a statement fails; how that reaches the console was not traced.

The server answers with `[u8 1]` first, then `[u8 action][u32 define][u32 schedule][0x913 record]` as it holds them; after a
create the schedule number and the first dword of the record are the new `ScheduleIdx`. The console reads all of it, ignores it, and asks for the
schedule list again (LAB_100042f0).

### The schedule record (0x913 bytes)

Packed, little endian. Proven three ways: the console's builder (SR_Scheduler.dll FUN_100034e0), the list reader
(FUN_10003f50: reads 4, 4, 16, 16, 4, 4, seven bytes, 4, 4, 4, 0x100, 0x7d0) and the argument list the shard passes to
`_InsertSchedule` (SR_ShardManager.exe FUN_004729a0: define, two dates, twelve numbers, two strings).

| Offset | Size | Field | Filled from (control id, caption) |
|---|---|---|---|
| 0x000 | u32 | ScheduleIdx | 0 in a request; the server fills it |
| 0x004 | u32 | ScheduleDefineIdx | the selected definition |
| 0x008 | 16 | start date-time | date picker 0x3f6 "Date:" |
| 0x018 | 16 | end date-time | date picker 0x3f7 |
| 0x028 | u32 | Type, 1 to 10 | combo 0x3ee |
| 0x02c | u32 | Type Data | edit 0x3fb |
| 0x030 | u8 | day of week, 1 = Sunday to 7 = Saturday | combo 0x3ff |
| 0x031 | u8 | Day | edit 0x3fe |
| 0x032 | u8 | Week | edit 0x3fd |
| 0x033 | u8 | Month | edit 0x3fc |
| 0x034 | u8 | start hour | time picker 0x3f9 "Start Time" |
| 0x035 | u8 | start minute | same picker |
| 0x036 | u8 | start second | same picker |
| 0x037 | u32 | duration in seconds | edits 0x411..0x414 (days, hours, minutes, seconds): `D*86400 + H*3600 + M*60 + S` |
| 0x03b | u32 | Repeat Min | edit 0x400 |
| 0x03f | u32 | Active Min | edit 0x401 |
| 0x043 | char[256] | Param ("reserved") | edit 0x40d |
| 0x143 | char[2000] | Description | edit 0x40a |

A date-time is six little-endian `u16` (year, month, day, hour, minute, second) and four reserved bytes. The console writes the
reserved bytes as 0. The same 16 bytes are the occurrence time of `0x8020` (SR_Scheduler.dll FUN_100078c0 prints it with
`%d-%02d-%02d %02d:%02d:%02d`; a real answer holds `ea 07 0a 00 09 00 15 00 25 00 35 00 00 00 00 00` for 2026-10-09 21:37:53).
The library keeps the reserved bytes and the bytes after the NUL of the text fields, so a record that was read is written back unchanged.

The field names come from the dialog captions. The type names below are the captions of the type combo ("%02d - name"):
1 every day; 2 every (Day Term) days on Day; 3 every week on a weekday; 4 every (Week Term) weeks on a weekday of a week;
5 every month on a weekday of a week; 6 every month on Day; 7 every (Month) months, the (Month Term)th month, weekday of a week;
8 every (Month) months, the (Month Term)th month, Day; 9 every (Repeat Min) minutes, active (Active Min) minutes; 10 at once.
The exact meaning of Type Data against Month for types 7 and 8 rests on those captions and the validator only.

### What the console checks before a create (SR_Scheduler.dll FUN_10001fa0)

The library does the same in `PrepareScheduleRecord`, and `BuildScheduleCreate` refuses a record that fails it.
First the hour, minute and second of both dates are cleared. Then, in this order:

| Type | Every value must be above 0 |
|---|---|
| any | duration (signed compare) |
| 2 | Type Data, Day |
| 3 | day of week |
| 4 | Type Data, Week, day of week |
| 5 | Week, day of week |
| 6 | Day |
| 7 | Type Data, Month, Week, day of week |
| 8 | Type Data, Month, Day |
| 9 | Repeat Min, Active Min |
| 1, 10, other | nothing more |

Type 10 then copies the start time of day (0x034 to 0x036) into the start date and sets the end to start + duration + 10 seconds.
The console lets a time function normalise the sum; the library does calendar arithmetic without a time zone.
The console shows the messages "Duration is wrong", "Type Term Value is wrong", "Day Value is wrong", "DayOfWeek Value is wrong",
"Week Value is wrong", "Month Value is wrong", "Repeat Minute Value is wrong" and "Active Minute Value is wrong". The library gives the same texts, except that the first one leaves out the zero that retail prints in brackets.

### 0x4020 and 0x8020

The begin and end strings are `%02d-%02d-%02d %02d:%02d:%02d` from the pickers 0x418/0x41a and 0x419/0x41b. The console refuses
to send when no shard is selected or the shard state is below 4. The shard runs
`SELECT * FROM _LogSchedule ... WHERE OccureTime >= '%s' AND OccureTime <= '%s'` (SR_ShardManager.exe FUN_00473060).
The answer's result byte is compared with 1 by the console; any other value shows "Result is Failed !!". Rows are read only for result 1.

## Console verbs

| Verb | Kind | What it sends |
|---|---|---|
| `sr-scheduler defines <body-id>` | read | `0x4019`, empty |
| `sr-scheduler schedules <body-id> <define-index>` | read | `0x401a`; prints every record |
| `sr-scheduler delete <body-id> <define-index> <schedule-index>` | write, needs `--yes` | `0x401b` action 1; exit 1 and an error when the answer's result is not 1 |
| `sr-scheduler log <body-id> <begin> <end>` | read | `0x4020` |

The library has a builder for create (`BuildScheduleCreate`), but the console has no create verb in this release.
The old verb `update` was removed: it sent a free-form `0x401b` whose first byte was the action, so `update ... 0 ...` created and `update ... 1 ...` deleted.

## Still open

* How a failed `_InsertSchedule` or `DELETE` reaches the console (the server sets the message state to 7).
* Whether the console reads the schedule list when the result byte of `0x801a` is not 1 (it reads the byte and does not compare it).
