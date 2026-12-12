# Test vectors

Plain text, one case per block. The C++ library and the C# library (`Silkroad.Smc`) read these same files and
must pass every case. No JSON or other parser is needed.

## Game builds

The vectors are grouped by game build, one folder each. This repository has one build so far:

| Folder | Game build |
|---------------|----------------------------|
| `vsro-1.188/` | vSRO 1.188 (the vSRO client and server of that version) |

Every file starts with a comment line `# build: <folder name>`. The test programs check that the line is there and
names the folder the file is in. A later build gets its own folder next to this one; the messages of one build never
mix with another.

## Files in `vsro-1.188/`

| File | Content |
|-------------------|-------------------------------------------------------------------------------------------|
| `session.txt` | Login (0x7001 / 0xB001), ident (0x2001), architecture (0x7002 / 0xB002), concurrent users (0x7204 / 0xB204), keep-alive (0x2002) |
| `usercontrol.txt` | UserControl plugin: user query (0x7200 / 0xB200) and ban (0x7201 / 0xB201) |
| `cas.txt` | CAS plugin: character lookups (0x4009 / 0x400A, inner), chat session (0x7416), chat log (0x7418), searches (0x7419 / 0x741B), item action (0x3414), statistics (0x741A), list request (0x7413), and their answers (0x8009, 0x800A, 0x3415, 0x3417, 0xB203, 0xB413, 0xB416, 0xB418, 0xB419, 0xB41A, 0xB41B) |
| `module_patch.txt` | ModulePatch plugin: version list request (0x7003), prepare patch (0x7104), file ack (0xA004), upload manifest (0x7100), and the answers and pushes (0xB003, 0xB100, 0xB104, 0x3101, 0x3102, 0x6004, 0x1004) |
| `server_control.txt` | ServerControl plugin: faculty and performance polls (0x7005 / 0x7009), launch and shutdown (0x7006 / 0x7007 / 0x7308), service start/stop (0x7008), shard rename and maximum users (0x7010), service type (0x7011), shard service list (0x7012), article and franchise refresh (0x7202 / 0x7205), suspect-user list (0x4014), and their answers (0x2005, 0xB005-0xB012, 0xB202, 0xB205, 0xB308, 0x8014) |
| `sr_notice.txt` | SR_Notice plugin: send notice (0x4004) and its answer (0x8004) |
| `notice.txt` | Notice plugin: list (0x7206 / 0xB206), add (0x7207 / 0xB207), delete (0x7208 / 0xB208), edit (0x7209 / 0xB209) |
| `concurrent_user_log.txt` | ConcurrentUserLog plugin: log request (0x7412) and answer (0xB412) |
| `sr_user_punishment.txt` | SR_UserPunishment plugin: queries (0x7407, 0x7405), register/update (0x7408), answers (0xB407, 0xB408, 0xB406) |
| `sr_user_edit.txt` | SR_UserEdit plugin: account lookup (0x7411), relayed edits (0x4007), answers (0x8007, 0xB411), relay failure (0xB203) |
| `sr_statistics.txt` | SR_Statistics plugin: report key (0x4005) and its answer (0x8005) per report kind, relay failure (0xB203) |
| `sr_scheduler.txt` | SR_Scheduler plugin: requests (0x4019, 0x401A, 0x401B, 0x4020), answers (0x8019, 0x801A, 0x801B, 0x8020), relay failure (0xB203) |
| `security.txt` | Security plugin: description requests (0x7300, 0x7301, 0x7304, 0x7305, 0x7307) and answers (0xB300, 0xB301, 0xB304, 0xB305, 0xB307), refresh push (0x3306), user requests (0x7400-0x7403) and answers (0xB400-0xB403) |
| `sr_user_log.txt` | SR_UserLog plugin: log queries (0x400B, 0x4001, 0x4018, 0x400E, 0x7404), answers (0x800B, 0x8001, 0x8018, 0x800E, 0xB404), relay failure (0xB203) |
| `sr_user_data.txt` | SR_UserData plugin: history, detail, nickname and page searches (inner 0x4001, 0x4002, 0x4008 and the opcode-taking searches), answers (0x8002, 0x8008, 0x800C, 0x8010), relay failure (0xB203) |

There is one file per plugin. The comment block at the top of each file says which fields every `kind` has.

## Format

- UTF-8 text with LF line endings.
- Blank lines and lines that start with `#` are ignored.
- A case starts with `case <name>` and ends with `end`. Names are unique inside a file.
- Between them are `key = value` lines. The first `=` splits the line. Spaces around it are ignored.
- Every case has a `kind` and a `direction`. The kind says which check runs; the direction is `c2s` (the console sends
  the message) or `s2c` (the server sends it). A message of a plugin carries its `opcode_u16`.

Field values:

- Bytes are lower case hex digits without spaces, in wire order. `-` is an empty byte string.
- A field whose name ends in `_u8`, `_u16` or `_u32` is a number. It is written as hex digits, most
  significant digit first, with 2, 4 or 8 digits. Example: `opcode_u16 = 7001` is the number 0x7001 and travels on the
  wire as the bytes `01 70`.
- A field whose name ends in `_ok`, or the field `failed`, is `1` or `0`.
- Text fields (`user`, `password`, `text`, `name`, `reason_text`, `message`) are plain text without a line break. `-` is
  the empty text. `repeat:<char>:<count>` stands for `<count>` copies of one character (`repeat:a:129`), so a limit
  case does not need a long line.
- Lists are written with commas and no spaces: `counts = 0,0,0,0,0,2,0,0,0`. A list of `id:users` pairs is
  `0003:0000,0102:000a`. A list with nothing in it is `-`.
- Other fields are plain words (`kind`, `direction`, `result`, `error`) or decimal counts (`rows`).

What a case checks:

- `c2s` cases: build the message from the fields and compare opcode and body byte for byte. A case with
  `result = refused` must produce no message at all (the builders return an empty packet with opcode 0).
- `s2c` cases: decode the body (the opcode is part of the check) and compare every field. A case with
  `result = refused` must be refused: the decoder reports a failure and gives no result.

## Writing a test runner

1. Read the file, build a list of cases, each a map from field name to value.
2. Check the `# build:` line.
3. For each case, switch on `kind` and run the check named in the file header.
4. Fail on an unknown `kind`, a missing field, or a file that holds no cases.

Do not skip a case because it looks odd. The refusal cases are part of the contract: an
implementation that is more lenient or stricter than the vectors is not compatible.

## Where the values come from

- Login bodies were computed by an independent script and are reproduced byte for byte by both libraries.
- The 18 byte concurrent-user answer (`user_poll_retail_answer`) and the login refusals `02`, `02 02` and `02 03` are
  answers of a retail GlobalManager. The refusals `02 01` and `02 04` have
  not been captured from a retail server.
- The architecture bodies and the other concurrent-user bodies follow the documented layout, with fixed record
  patterns (see the top of `session.txt`).
- The UserControl row layout is written out field by field from the plugin's reader; the other bodies are derived from
  it by a script (more rows, other values, truncations).
- Every message the server sends is only decoded by the libraries, so those cases have no encode check.
