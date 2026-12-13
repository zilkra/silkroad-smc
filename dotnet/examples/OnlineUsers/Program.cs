// Logs in to a GlobalManager and prints how many players are online on each shard.
//
//   SMC_PASS=... dotnet run -- 127.0.0.1 15880 operator
using System;
using System.IO;
using Silkroad.Smc;

string? password = Environment.GetEnvironmentVariable("SMC_PASS");
if (args.Length != 3 || password == null)
{
    Console.Error.WriteLine("usage: OnlineUsers <host> <port> <user>   (the password is read from SMC_PASS)");
    return 2;
}

SmcSession connected;
try
{
    connected = await SmcSession.ConnectAsync(args[0], ushort.Parse(args[1]));
}
catch (IOException e)
{
    Console.Error.WriteLine(e.Message);
    return 1;
}
using SmcSession session = connected;

LoginError login = await session.LoginAsync(args[2], password);
if (login != LoginError.None)
{
    Console.Error.WriteLine("login failed: " + login);
    return 1;
}

UserPoll poll = await session.PollUsersAsync();
foreach (UserPollShard shard in poll.Shards)
{
    Console.WriteLine($"shard {shard.Id}: {shard.Users} online");
}
return 0;
