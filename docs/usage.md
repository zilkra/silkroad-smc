# Using smc

`smc` is a command-line console for a vSRO 1.188 server. It does what the retail Service Manager console does,
one command at a time, so you can run it from a script or a scheduled task. It talks to the GlobalManager of the
server (the same address the retail console connects to).

Read [STATUS.md](STATUS.md) before you use a command on a live server. Many commands are confirmed against a
retail server, but some are not.

## Get the program

Download `smc-<version>-windows-x64.zip` or `smc-<version>-linux-x64.tar.gz` from the releases page of this
repository, or build it yourself (see the README). Each archive holds the program, `LICENSE` and `README.md`.

- Windows: the program is `smc.exe`. It does not need the Visual C++ runtime installed.
- Linux: the C++ runtime is linked into the program. The program needs glibc 2.35 or newer (Ubuntu 22.04 or
  newer, Debian 12 or newer). On an older system, build it from source.

## Connect

```
smc --gm <host:port> --user <name> --pass-env <VARIABLE> <plugin> <verb> [arguments] [--yes] [--json]
```

| Option | Meaning |
|---|---|
| `--gm host:port` | The address and port of the GlobalManager. Required. |
| `--user name` | The SMC account name. Required. |
| `--pass-env VARIABLE` | The name of an environment variable that holds the password. Required. |
| `--target vsro` | The game build of the server. `vsro` (vSRO 1.188) is the default and the only one that works today; `isro-r` is refused until it is supported. |
| `--yes` | Allow a command that changes the server. Without it, such a command is refused before `smc` connects. |
| `--json` | Print the result as JSON (see below). |

The options can stand anywhere in the command. An argument that contains spaces must be quoted, as your shell
requires. Put `--` before an argument that starts with dashes. Options must then come before it:
`sr-notice send --yes 7 -- "--- restart ---"`.

### Why the password is not a command-line option

A password given on the command line is visible to every user on the machine in the process list, and it stays in
your shell history. An environment variable is not shown in either. `smc` has no `--pass` option and refuses one.

Windows (PowerShell):

```
$env:SMC_PASS = "your password"
.\smc.exe --gm 192.0.2.10:15880 --user operator --pass-env SMC_PASS session users
```

Linux:

```
read -rs SMC_PASS && export SMC_PASS
./smc --gm 192.0.2.10:15880 --user operator --pass-env SMC_PASS session users
```

`smc` logs in with the account, runs the one command, and closes the connection. Each command waits up to 10
seconds to log in and up to 10 seconds for the server's answer. `module-patch upload` goes on as long as the server
keeps sending something at least every 10 seconds.

## Find a command

```
smc help                 every plugin and its verbs
smc <plugin> help        the verbs of one plugin
smc --version            the version
```

These need no server and no login. A verb marked `(write)` changes server state and needs `--yes`. If you run a
read verb without its arguments, it prints its usage line.

## Output

By default `smc` prints plain text for people to read.

With `--json`, `smc` prints one JSON object per line. Check the exit code first, then the object.

- A failure has `"ok":false`. When the command was wrong, the connection failed or the answer could not be used, it is
  `{"plugin":"cas","verb":"chat","ok":false,"error":"..."}`. When the server answered with a failure, most verbs print
  their own fields instead, such as the server's reason.
- A success is one object per line, or one per record when a verb returns several records. The fields depend on
  the verb. Most objects have `"ok":true`. Some carry the answer's opcode (for example `"opcode":"0xb206"`)
  instead of a plugin and verb name.
- Text that comes from the server is escaped, so a line is always valid JSON.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | The command ran and the server answered it as expected. |
| 1 | It could not connect or log in, the login was refused, the server did not answer in time, the session closed, or the server reported that the command failed. |
| 2 | The command line is wrong: an unknown plugin or verb, a missing or bad argument, a write verb without `--yes`, or an environment variable that is not set. The command was not sent to the server. `smc` may have logged in before it found the mistake. |

## Examples

The examples assume the address and variable from the Connect section.

Show the shards and how many users are online:

```
smc --gm 192.0.2.10:15880 --user operator --pass-env SMC_PASS session users
```

```
concurrent users: total 412, second 398, third 0 (leading byte 22)
  shard 3: 412 user(s)
```

List every logged-in user, as JSON:

```
smc --gm 192.0.2.10:15880 --user operator --pass-env SMC_PASS user-control query "*" --json
```

Show the server topology as the GlobalManager reports it:

```
smc --gm 192.0.2.10:15880 --user operator --pass-env SMC_PASS server-control topology
smc --gm 192.0.2.10:15880 --user operator --pass-env SMC_PASS session architecture
```

Send an in-game notice to one shard (this is a write, so it needs `--yes`):

```
smc --gm 192.0.2.10:15880 --user operator --pass-env SMC_PASS sr-notice send 7 "Maintenance in 10 minutes" --yes
```

In a script, test the exit code:

```
if ! ./smc --gm 192.0.2.10:15880 --user operator --pass-env SMC_PASS session ping; then echo "SMC login failed"; fi
```

## Ids that the commands ask for

- A `shard-body-id`, `body-id` or `node-id` is the numeric id the GlobalManager gives to a server process in
  your cluster. It is not the shard id. `session servers` lists them. For a `shard-body-id` use the "body id" it prints for
  the shard, which is the id of that shard's ShardManager.
- A `time` is text such as `"2026-01-02 03:04:05"`.
- A `hex` argument is hexadecimal bytes, for example `0a1b2c`.
- A text is sent as the bytes your shell passes to `smc`. The servers do not convert it, and the game client reads it with
  the code page of the player's Windows. For non-English notices those two must match. On Windows `smc` uses your system's
  ANSI code page. On Linux the shell gives UTF-8, so convert the text first, for example with `iconv -t CP1254`.
- A read command refuses a `'` in its arguments. The GlobalManager puts search texts between quotes in a database command,
  so a quote could change that command. The libraries do not check this: remove quotes from text you got from somebody else.
- A number written `u8`, `u16` or `u32` must fit in 8, 16 or 32 bits. `smc` rejects a larger value.

## Commands

Every verb of every plugin. `(write)` verbs need `--yes`. The state of each one is in [STATUS.md](STATUS.md).
Commands marked "unconfirmed" there send a layout that is not confirmed. Use them on a test server first.

### session (the connection itself)

| Verb | Arguments | Kind | What it does |
|---|---|---|---|
| `ping` | none | read | Logs in and prints `ok`. Use it to test the address, the account and the password. |
| `users` | none | read | Prints the user counts and the users per shard. |
| `servers` | none | read | Lists the server processes with their ids, ports and states, and the body id of each shard. |
| `architecture` | none | read | Prints the number of records in each server list and the shard ids. |

### cas (GM calls)
| Verb | Arguments | Kind |
|---|---|---|
| `char` | `<body-id> <character-name>` | read |
| `char-flag` | `<body-id> <flag-u8: 1 lookup for a CAS item, 2 lookup to invite the player> <character-name>` | read |
| `search` | `<begin> <end> <category-u8> <finish-type-u8> <shard-u16> <serial-u32> [report-user] [report-char] [target-char]` | read |
| `query` | `<shard-u16> <query-by-u8> <query> <begin> <end>` (query at most 20 bytes) | read |
| `stats` | `<category-u8: 2 hour, 3 shard, 4 category, 5 GM, 6 GM process> <begin> <end>` | read |
| `list` | none | read |
| `events` | `<seconds>` (prints the pushed GM-call events `0x3417` and item updates `0x3415`, up to 86400 s) | read |
| `chat` | `<op-u8: 0 invite, 1 close, 2 chat line> <id-u32> [text]` | write |
| `action` | `<cas-index-u32>` | write |
| `action-flag` | `<action-u8> <cas-index-u32> <flag-u8>` | write |
| `action-2text` | `<action-u8> <cas-index-u32> <text1> <text2>` | write |
| `action-3text` | `<action-u8> <cas-index-u32> <text1> <text2> <text3>` | write |

Dates are written like the retail console writes them, `Y-M-D h:m:s` without zero padding, for example `2026-1-2 03:04:05`.

### concurrent-user-log
| Verb | Arguments | Kind |
|---|---|---|
| `log` | `<shard-id, 0 = all shards> <period 0 hour, 1 day, 2 week, 3 month> <begin-time> <end-time>` | read |

Each row shows its begin and end time, the shard and the number of users.

### module-patch
| Verb | Arguments | Kind |
|---|---|---|
| `versions` | none | read |
| `upload` | refused: the file transfer step of a patch is not known yet, so nothing is sent | write |

### notice (launcher notices)

| Verb | Arguments | Kind |
|---|---|---|
| `list` | `[content-id 0-255]` | read |
| `add` | `<content-id 0-255> <subject> <text>` | write |
| `edit` | `<id> <subject> <text>` | write |
| `delete` | `<id>` | write |

The subject is at most 80 bytes and the text at most 1024 bytes.

### security (console accounts and groups)

| Verb | Arguments | Kind |
|---|---|---|
| `query` | `<account name>` (at most 128 bytes; `%` stands for any text) | read |
| `add-desc` | `<name> <description>` (name up to 64 bytes, description up to 256) | write |
| `del-desc` | `<description-id>` | write |
| `assign-desc` | `<group-id 0-255> <description-id>` | write |
| `unassign-desc` | `<group-id 0-255> <description-id>` | write |
| `edit-desc` | `<description-id> <description>` | write |
| `add-user` | `@<file>` (a file with the 518-byte user record) | write |
| `del-user` | `<user-id>` | write |
| `change-user` | `@<file>` (a file with the 518-byte user record; this changes a password or a group) | write |

### server-control

| Verb | Arguments | Kind |
|---|---|---|
| `topology` | none | read |
| `faculty` | `<node-id>` | read |
| `perf` | `<machine-node-id>` | read |
| `shard-services` | none | read |
| `suspect-show` | `<shard-body-id>` | read |
| `launch` | `<node-id>` | write |
| `shutdown` | `<node-id>` | write |
| `kill` | `<node-id>` (forced shutdown) | write |
| `start-service` | `<node-id>` | write |
| `stop-service` | `<node-id>` | write |
| `monitor` | `[--no-polls]` (commands on stdin) | write |
| `rename-shard` | `<shard-id> <name>` (at most 16 bytes) | write |
| `set-max-user` | `<shard-id> <max-users>` | write |
| `set-service-type` | `<shard-id> <operating\|examine\|hidden>` (or 0 operating, 1 examine, 2 hidden) | write |
| `refresh-article` | none | write |
| `refresh-franchise-ip` | none | write |
| `suspect-register` | `<shard-body-id> <jid> [<jid> ...]` | write |
| `suspect-unregister` | `<shard-body-id> <jid> [<jid> ...]` | write |

`monitor` stays connected until `quit` or the end of stdin. It sends the plugin-init `0x7012` at connect, polls every node in state 4
or 5 (`0x7005`) and every MachineManager in state 4 or 5 (`0x7009`) every 5000 ms, sends the `0x7204` status poll every 1666 ms, and
prints each answer and state change as a line (`--no-polls` hides the faculty and performance answers). Type `launch`, `shutdown`,
`kill`, `start-service` or `stop-service` followed by a node id, `list`, `help` or `quit`. The same refusals as the one-shot verbs
apply, and one lock per node covers all of them: 10000 ms after a launch or shutdown, 60000 ms after a kill, 1000 ms after a service
command. A second command for that node is refused until the module answers or the window elapses. With `--json` it refuses to run.
On end of input it waits for the open commands to be answered or to expire, then exits.

`launch`, `shutdown`, `kill`, `start-service` and `stop-service` start and stop real server processes. They first read the
server list and refuse what the retail console refuses: for example shutting down the GlobalManager, the certification server
or a MachineManager, a node that is already offline, or a node that is not in the list.

### sr-notice (in-game notice)

| Verb | Arguments | Kind |
|---|---|---|
| `send` | `<shard-body-id> <text>` (one shard per call) | write |

### sr-scheduler
| Verb | Arguments | Kind |
|---|---|---|
| `defines` | `<body-id>` | read |
| `schedules` | `<body-id> <define-index>` (the index of a row of `defines`) | read |
| `log` | `<body-id> <begin-time> <end-time>` | read |
| `delete` | `<body-id> <define-index> <schedule-index>` | write |

There is no `update`: the retail ShardManager acknowledges an update and changes nothing. Creating a schedule is in the
library only (`BuildScheduleCreate`).

### sr-statistics
| Verb | Arguments | Kind |
|---|---|---|
| `report` | `<body-id> <kind> [value] [date1] [date2]` | read |

Kind 2 takes a value from 1 to 127, kind 3 takes a date, kind 8 takes begin and end dates, and kind 13 takes a value from 10
to 60 and two dates. Dates are written `Y-M-D hh:mm:ss`, for example `2026-12-1 00:00:00`. Kinds 1, 4, 5, 6, 7, 9, 10, 11
and 25 take no argument. Like the retail console, kinds 3 and 5 always ask for buckets of 5 levels and kinds 4, 7 and 10 for
the top 100. A query error is shown with the retail text, for example `error code 4 (cannot find target)`.

### sr-user-data
| Verb | Arguments | Kind |
|---|---|---|
| `history` | `<shard-body-id> <item-serial>` (decimal) | read |
| `detail` | `<shard-body-id> <page> <character-name> [row-data-u32]` | read |
| `nick` | `<shard-body-id> <mode 1-3> <nickname>` | read |
| `char` | `<shard-body-id> <page 1, 5, 6 or 9> <character-name>` (5 is the quest list) | read |
| `guild` | `<shard-body-id> <page 8 or 12> <guild-name>` | read |
| `guild-storage` | `<shard-body-id> <guild-name>` | read |
| `char-item` | `<shard-body-id> <page 2, 3, 4, 7 or 14> <character-name>` | read |
| `siege` | `<shard-body-id> <fortress-id-u32>` | read |
| `refresh` | `<shard-body-id> <first-u8> <second-u8>` (job ranking) | read |

### sr-user-edit (edit characters and items)
| Verb | Arguments | Kind |
|---|---|---|
| `account` | `<user-name>` | read |
| `lookup` | `<shard-body-id> <character-name>` | read |
| `char-info` | `<shard-body-id> <position\|pk\|occupation\|occupation-nick\|timed-jobs\|training-camp\|training-camp-members> <character-name>` | read |
| `characters` | `<shard-body-id> <user-jid>` (the characters of an account; the JID is the one `account` returns) | read |
| `guild-info` | `<shard-body-id> <guild\|character> <guild-or-character-name>` | read |
| `member-nick-lookup` | `<shard-body-id> <guild-name>` (the old name `guild` still works) | read |
| `item-search` | `<shard-body-id> <inventory\|avatar\|storage\|guild-storage> <name\|serial> <name-or-decimal-serial>` | read |
| `delete` | `<shard-body-id> <character-name>` (deletes the character permanently) | write |
| `rename` | `<shard-body-id> <user-jid> <char-id> <old-name> <new-name>` (the JID is the one `account` returns) | write |
| `member-nick` | `<shard-body-id> <guild-name> <character-name> <new-nick>` | write |

The reading verbs can only read. Stat, PK, guild and item edits are in the library, but have no verb.

### sr-user-log (logs, all read-only)

| Verb | Arguments |
|---|---|
| `cash` | `<body-id> <text1> <text2> <text3>` |
| `game` | `<body-id> <selector-a-u8> <selector-b-u8> <text1> <text2> <text3> <text4> [limit-u32] [--marker]` |
| `event` | `<body-id> <cursor-u32> <server-event-id-u32> <field3-u8> <from-time> <to-time>` |
| `siege` | `<body-id> <fortress-id-u32> <category-u8> <from-time> <to-time>` |
| `smlog` | `<user-id> <category-u8> <begin-time> <end-time>` (an empty user id means every user, category 0 means all) |

### sr-user-punishment
| Verb | Arguments | Kind |
|---|---|---|
| `list` | `<user-id>` (searches the user list, at most 128 bytes) | read |
| `blocked` | none (users that are blocked now) | read |
| `expired` | none (users whose block has expired) | read |
| `punishments` | `<user-id>` | read |
| `register` | `<serial-u32> <user-jid-u32> <block-type-u8> <executor> <shard-id-u16> <text1> <text2> <text3> <text4> <text5> <date1> <date2> <date3> <date4>` | write |
| `update` | the same arguments as `register` | write |
| `lift` | `<user-id> <serial-u32>` | write |

A date is 32 hexadecimal digits (16 bytes): six 16-bit words (year, month, day, hour, minute, second), then four
zero bytes.

The account database must have the table `sr_member1`, which the server's own ban procedures read. The stock database script
does not create it. Without it the server records the punishment and answers with a failure (reason 1), but the account is
not blocked. Check for the table before you use `register`.

### user-control

| Verb | Arguments | Kind |
|---|---|---|
| `query` | `<text or *>` (`*` lists every logged-in user) | read |
| `watch` | `<seconds>` (listens for user pages and ban results) | read |
| `ban` | `<account-name>` | write |

## Safety

- Use an SMC account that has only the permissions the job needs. A script that only reads logs should log in with
  an account that cannot stop servers or edit characters. Do not use your owner account in a scheduled task.
- Never expose the GlobalManager port to the internet. The console protocol is not encrypted. The password is
  sent only as an MD5 hash, and anyone who can read the traffic can log in with that hash. Keep the port on a private network, and reach it
  from outside with an SSH tunnel or a VPN. For example, `ssh -L 15880:127.0.0.1:15880 you@your-server` and then
  `--gm 127.0.0.1:15880`.
- Write commands change a running server, and some cannot be undone. Run a new write command on a test server
  first, and read its state in [STATUS.md](STATUS.md).
- Do not put the password in a script. Read it from a protected file or a secret store into the environment
  variable for the one command.
