# Documentation

**I want to run commands on my server**

- [usage.md](usage.md): install `smc`, connect, every command with its arguments, JSON output, exit codes and safety.
- [STATUS.md](STATUS.md): every operation, and whether a retail server has accepted it. Read it before you use a command
  that changes a live server.

**I want to use the library in my program**

- [library.md](library.md): add the C++ or the .NET library to a project, log in, send a request and read the answer.
- [cpp/examples](../cpp/examples) and [dotnet/examples](../dotnet/examples): small programs you can run.

**I want to know how the protocol works**

- [console-session.md](console-session.md): the connection, the login, the keep-alive and the relay to a shard.
- [plugins/](plugins): the messages of each plugin, where each layout comes from and what is still open.
- [BINARIES.md](BINARIES.md): the exact retail files this project describes, with their hashes.

**I want to change the code**

- [CONTRIBUTING.md](../CONTRIBUTING.md): the rules, the code style and the tests.
- [dotnet/PORTING.md](../dotnet/PORTING.md): how a C++ plugin codec is ported to .NET.
- [vectors/README.md](../vectors/README.md): the test cases that both languages read.

## Words used here

| Word | Meaning |
|---|---|
| SMC | Service Manager, the retail admin console (`SMC.exe`) and its plugin DLLs |
| GlobalManager | The server process the console logs in to, port 15880 by default |
| shard | One game world. Its ShardManager answers the requests that the GlobalManager relays |
| body id | The number the GlobalManager gives a server process. It is not the shard id |
| codec | The code that builds a request and reads an answer |
| retail server | The original vSRO 1.188 server programs |
| unconfirmed | The binaries do not settle a field, or a retail server has not accepted the message yet |
