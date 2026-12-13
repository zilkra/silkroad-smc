using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Silkroad.Net;
using Xunit;

namespace Silkroad.Smc.Tests
{
    /// <summary>The server end of a <see cref="PipeTransport"/>: reads the console's frames and sends plain frames back.</summary>
    internal sealed class ServerPeer
    {
        private readonly PipeTransport _transport;

        public ServerPeer(PipeTransport transport)
        {
            _transport = transport;
        }

        /// <summary>The next frame the console sent, or null when none arrives in time (or the pipe is closed).</summary>
        public Packet? Read(int timeoutMs = 5000)
        {
            if (!_transport.WaitReadable(timeoutMs))
            {
                return null;
            }
            byte[] size = new byte[2];
            if (!_transport.RecvAll(size))
            {
                return null;
            }
            int body = (size[0] | (size[1] << 8)) & 0x7fff;
            byte[] frame = new byte[6 + body];
            frame[0] = size[0];
            frame[1] = size[1];
            if (!_transport.RecvAll(new Span<byte>(frame, 2, frame.Length - 2)))
            {
                return null;
            }
            return Packet.Parse(frame);
        }

        public void Send(Packet packet)
        {
            Assert.True(_transport.SendAll(packet.Frame(null, false)));
        }

        public void Send(ushort opcode, params byte[] body) => Send(new Packet { Opcode = opcode, Body = body });

        public void Close() => _transport.Close();

        public Packet Expect(ushort opcode)
        {
            Packet? packet = Read();
            Assert.NotNull(packet);
            Assert.Equal(opcode, packet!.Opcode);
            return packet;
        }
    }

    public class SessionTests
    {
        private static readonly byte[] GlobalManagerIdent = Ident("GlobalManager");

        private static byte[] Ident(string name)
        {
            byte[] text = Encoding.ASCII.GetBytes(name);
            return new byte[] { (byte)text.Length, 0 }.Concat(text).Concat(new byte[] { 0 }).ToArray();
        }

        private static byte[] EmptyArchitecture() => new byte[SessionCodec.ArchitectureListCount];

        private static byte[] PollBody(ushort shardId, ushort users) =>
            new byte[] { 0x16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, (byte)shardId, (byte)(shardId >> 8), (byte)users, (byte)(users >> 8) };

        private sealed class Rig : IDisposable
        {
            public SmcSession Session = null!;
            public ServerPeer Server = null!;

            public void Dispose() => Session.Dispose();
        }

        // A session logged in over a pipe without the security handshake. The server answered the automatic architecture
        // request unless told not to.
        private static async Task<Rig> LoggedIn(SmcSessionOptions? options = null, bool answerArchitecture = true)
        {
            (PipeTransport client, PipeTransport server) = PipeTransport.CreatePair();
            options = options ?? new SmcSessionOptions();
            options.SecurityHandshake = false;
            Rig rig = new Rig { Session = new SmcSession(client, options), Server = new ServerPeer(server) };
            Task<LoginError> login = rig.Session.LoginAsync("operator", "pa55word");
            rig.Server.Expect(SessionCodec.OpIdent);
            rig.Server.Send(SessionCodec.OpIdent, GlobalManagerIdent);
            rig.Server.Expect(SessionCodec.OpLogin);
            rig.Server.Send(SessionCodec.OpLoginResult, 0x01);
            Assert.Equal(LoginError.None, await login);
            if (options.RequestArchitecture)
            {
                rig.Server.Expect(SessionCodec.OpArchitectureRequest);
                if (answerArchitecture)
                {
                    rig.Server.Send(SessionCodec.OpArchitecture, EmptyArchitecture());
                }
            }
            return rig;
        }

        [Fact]
        public async Task LoginSendsIdentThenLoginThenAsksForTheArchitecture()
        {
            (PipeTransport client, PipeTransport serverEnd) = PipeTransport.CreatePair();
            ServerPeer server = new ServerPeer(serverEnd);
            using (SmcSession session = new SmcSession(client, new SmcSessionOptions { SecurityHandshake = false }))
            {
                Task<LoginError> login = session.LoginAsync("operator", "pa55word");
                Packet ident = server.Expect(SessionCodec.OpIdent);
                Assert.Equal(SessionCodec.BuildIdentRequest().Body, ident.Body);
                server.Send(SessionCodec.OpIdent, GlobalManagerIdent);
                Packet request = server.Expect(SessionCodec.OpLogin);
                Assert.Equal(SessionCodec.BuildLoginRequest("operator", "pa55word").Body, request.Body);
                Assert.False(session.IsLoggedIn);
                server.Send(SessionCodec.OpLoginResult, 0x01);
                Assert.Equal(LoginError.None, await login);
                Assert.True(session.IsLoggedIn);

                Packet architecture = server.Expect(SessionCodec.OpArchitectureRequest);
                Assert.Empty(architecture.Body);
                Assert.Null(session.LatestArchitecture);
                server.Send(SessionCodec.OpArchitecture, EmptyArchitecture());
                for (int i = 0; i < 100 && session.LatestArchitecture == null; i++)
                {
                    await Task.Delay(20);
                }
                Assert.NotNull(session.LatestArchitecture);
                Task<Architecture> again = session.GetArchitectureAsync();
                server.Expect(SessionCodec.OpArchitectureRequest);
                server.Send(SessionCodec.OpArchitecture, EmptyArchitecture());
                Architecture received = await again;
                Assert.NotNull(session.LatestArchitecture);
                Assert.Empty(received.Shards);
            }
        }

        [Fact]
        public async Task TheLoginRequestCarriesOnlyTheHashOfThePassword()
        {
            Packet login = SessionCodec.BuildLoginRequest("operator", "pa55word");
            string body = Encoding.ASCII.GetString(login.Body);
            Assert.DoesNotContain("pa55word", body);
            Assert.Contains(Md5.Hex("pa55word"), body);
            await Task.CompletedTask;
        }

        [Theory]
        [InlineData("0202", LoginError.BadCredentials)]
        [InlineData("0203", LoginError.DbError)]
        [InlineData("0204", LoginError.AccessDenied)]
        [InlineData("0201", LoginError.Version)]
        [InlineData("02", LoginError.Version)]
        public async Task ARefusedLoginIsReturnedNotThrown(string answer, LoginError expected)
        {
            (PipeTransport client, PipeTransport serverEnd) = PipeTransport.CreatePair();
            ServerPeer server = new ServerPeer(serverEnd);
            using (SmcSession session = new SmcSession(client, new SmcSessionOptions { SecurityHandshake = false }))
            {
                Task<LoginError> login = session.LoginAsync("operator", "wrong");
                server.Expect(SessionCodec.OpIdent);
                server.Send(SessionCodec.OpIdent, GlobalManagerIdent);
                server.Expect(SessionCodec.OpLogin);
                server.Send(SessionCodec.OpLoginResult, Convert.FromHexString(answer));
                Assert.Equal(expected, await login);
                Assert.False(session.IsLoggedIn);
                Assert.Null(server.Read(300));   // nothing is asked of a server that refused the login
            }
        }

        [Fact]
        public async Task ThePeerNameIsComparedWithoutCase()
        {
            (PipeTransport client, PipeTransport serverEnd) = PipeTransport.CreatePair();
            ServerPeer server = new ServerPeer(serverEnd);
            using (SmcSession session = new SmcSession(client, new SmcSessionOptions { SecurityHandshake = false }))
            {
                Task<LoginError> login = session.LoginAsync("operator", "pa55word");
                server.Expect(SessionCodec.OpIdent);
                server.Send(SessionCodec.OpIdent, Ident("globalmanager"));
                server.Expect(SessionCodec.OpLogin);   // retail compares with NORM_IGNORECASE, so the login goes out
                server.Send(SessionCodec.OpLoginResult, Convert.FromHexString("0204"));
                Assert.Equal(LoginError.AccessDenied, await login);
            }
        }

        [Fact]
        public async Task APeerThatIsNotAGlobalManagerGetsNoLogin()
        {
            (PipeTransport client, PipeTransport serverEnd) = PipeTransport.CreatePair();
            ServerPeer server = new ServerPeer(serverEnd);
            using (SmcSession session = new SmcSession(client, new SmcSessionOptions { SecurityHandshake = false }))
            {
                Task<LoginError> login = session.LoginAsync("operator", "pa55word");
                server.Expect(SessionCodec.OpIdent);
                server.Send(SessionCodec.OpIdent, Ident("AgentServer"));
                Assert.Equal(LoginError.Transport, await login);
                Assert.Null(server.Read(300));
            }
        }

        [Fact]
        public async Task ATargetThatIsNotSupportedYetSendsNothing()
        {
            Assert.Equal(SmcTarget.Vsro, new SmcSessionOptions().Target);
            (PipeTransport client, PipeTransport serverEnd) = PipeTransport.CreatePair();
            ServerPeer server = new ServerPeer(serverEnd);
            using (SmcSession session = new SmcSession(client, new SmcSessionOptions { SecurityHandshake = false, Target = SmcTarget.IsroR }))
            {
                Assert.Equal(SmcTarget.IsroR, session.Target);
                Assert.Equal(LoginError.UnsupportedTarget, await session.LoginAsync("operator", "pa55word"));
                Assert.Null(server.Read(300));
            }
        }

        [Fact]
        public async Task CredentialsThatAreTooLongSendNothing()
        {
            (PipeTransport client, PipeTransport serverEnd) = PipeTransport.CreatePair();
            using (SmcSession session = new SmcSession(client, new SmcSessionOptions { SecurityHandshake = false }))
            {
                Assert.Equal(LoginError.BadCredentials, await session.LoginAsync(new string('u', 260), "x"));
                Assert.Equal(LoginError.BadCredentials, await session.LoginAsync("x", new string('p', 260)));
                Assert.Equal(0, serverEnd.Available);
            }
        }

        [Fact]
        public async Task TheLoginTimesOut()
        {
            (PipeTransport client, PipeTransport serverEnd) = PipeTransport.CreatePair();
            ServerPeer server = new ServerPeer(serverEnd);
            using (SmcSession session = new SmcSession(client, new SmcSessionOptions { SecurityHandshake = false, LoginTimeout = TimeSpan.FromMilliseconds(400) }))
            {
                Task<LoginError> login = session.LoginAsync("operator", "pa55word");
                server.Expect(SessionCodec.OpIdent);
                Assert.Equal(LoginError.Timeout, await login);
            }
        }

        [Fact]
        public async Task ALoginCanBeCancelled()
        {
            (PipeTransport client, PipeTransport serverEnd) = PipeTransport.CreatePair();
            ServerPeer server = new ServerPeer(serverEnd);
            using (SmcSession session = new SmcSession(client, new SmcSessionOptions { SecurityHandshake = false }))
            using (CancellationTokenSource cancel = new CancellationTokenSource())
            {
                Task<LoginError> login = session.LoginAsync("operator", "pa55word", cancel.Token);
                server.Expect(SessionCodec.OpIdent);
                cancel.Cancel();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => login);
            }
        }

        [Fact]
        public async Task ACancelledLoginSendsNoCredentialsLater()
        {
            (PipeTransport client, PipeTransport serverEnd) = PipeTransport.CreatePair();
            ServerPeer server = new ServerPeer(serverEnd);
            using (SmcSession session = new SmcSession(client, new SmcSessionOptions { SecurityHandshake = false }))
            using (CancellationTokenSource cancel = new CancellationTokenSource())
            {
                Task<LoginError> login = session.LoginAsync("operator", "pa55word", cancel.Token);
                server.Expect(SessionCodec.OpIdent);
                cancel.Cancel();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => login);
                server.Send(SessionCodec.OpIdent, GlobalManagerIdent);
                Assert.Null(server.Read(500));
            }
        }

        [Fact]
        public async Task ABrokenTransportDuringTheHandshakeIsATransportError()
        {
            using (SmcSession session = new SmcSession(new ThrowingTransport()))
            {
                Assert.Equal(LoginError.Transport, await session.LoginAsync("operator", "pa55word"));
            }
        }

        private sealed class ThrowingTransport : IByteTransport
        {
            public bool SendAll(ReadOnlySpan<byte> data) => throw new IOException("broken");

            public bool RecvAll(Span<byte> data) => throw new IOException("broken");

            public bool WaitReadable(int timeoutMs) => true;

            public void Close()
            {
            }

            public void Dispose()
            {
            }
        }

        [Fact]
        public async Task AnInfiniteLoginTimeoutWaits()
        {
            using (Rig rig = await LoggedIn(new SmcSessionOptions { LoginTimeout = Timeout.InfiniteTimeSpan, FrameTimeout = Timeout.InfiniteTimeSpan }))
            {
                Assert.True(rig.Session.IsLoggedIn);
            }
        }

        [Fact]
        public async Task ASecondLoginIsRefused()
        {
            using (Rig rig = await LoggedIn())
            {
                await Assert.ThrowsAsync<InvalidOperationException>(() => rig.Session.LoginAsync("operator", "pa55word"));
            }
        }

        [Fact]
        public async Task KeepAliveIsSentWhenIdleButNotBeforeTheLoginHasGoneOut()
        {
            (PipeTransport client, PipeTransport serverEnd) = PipeTransport.CreatePair();
            ServerPeer server = new ServerPeer(serverEnd);
            SmcSessionOptions options = new SmcSessionOptions { SecurityHandshake = false, RequestArchitecture = false, KeepAliveIdle = TimeSpan.FromMilliseconds(150) };
            using (SmcSession session = new SmcSession(client, options))
            {
                Task<LoginError> login = session.LoginAsync("operator", "pa55word");
                server.Expect(SessionCodec.OpIdent);
                Assert.Null(server.Read(700));    // several idle periods pass with the login still unsent: no keep-alive
                server.Send(SessionCodec.OpIdent, GlobalManagerIdent);
                server.Expect(SessionCodec.OpLogin);
                server.Send(SessionCodec.OpLoginResult, 0x01);
                Assert.Equal(LoginError.None, await login);
                Packet keepAlive = server.Expect(SessionCodec.OpKeepAlive);
                Assert.Empty(keepAlive.Body);
            }
        }

        [Fact]
        public async Task OnlyOneRequestPerAnswerOpcodeIsInFlight()
        {
            using (Rig rig = await LoggedIn())
            {
                Task<UserPoll> first = rig.Session.PollUsersAsync();
                Task<UserPoll> second = rig.Session.PollUsersAsync();
                rig.Server.Expect(SessionCodec.OpUserPollRequest);
                Assert.Null(rig.Server.Read(400));       // the second request waits for the first answer
                rig.Server.Send(SessionCodec.OpUserPoll, PollBody(3, 11));
                Assert.Equal(11, (await first).Shards[0].Users);
                rig.Server.Expect(SessionCodec.OpUserPollRequest);
                rig.Server.Send(SessionCodec.OpUserPoll, PollBody(3, 22));
                Assert.Equal(22, (await second).Shards[0].Users);
            }
        }

        [Fact]
        public async Task RequestsForDifferentAnswerOpcodesDoNotWaitForEachOther()
        {
            using (Rig rig = await LoggedIn())
            {
                Task<UserPoll> poll = rig.Session.PollUsersAsync();
                rig.Server.Expect(SessionCodec.OpUserPollRequest);
                Task<Packet> other = rig.Session.RequestAsync(new Packet { Opcode = 0x7777 }, 0xb777);
                rig.Server.Expect(0x7777);               // sent while the poll still waits
                rig.Server.Send(0xb777, 0x01);
                Assert.Equal(new byte[] { 0x01 }, (await other).Body);
                Assert.False(poll.IsCompleted);
                rig.Server.Send(SessionCodec.OpUserPoll, PollBody(1, 2));
                await poll;
            }
        }

        [Fact]
        public async Task ARequestTimesOutAndTheNextOneIsStillSent()
        {
            using (Rig rig = await LoggedIn(new SmcSessionOptions { RequestTimeout = TimeSpan.FromMilliseconds(300) }))
            {
                await Assert.ThrowsAsync<TimeoutException>(() => rig.Session.PollUsersAsync());
                rig.Server.Expect(SessionCodec.OpUserPollRequest);
                Task<UserPoll> again = rig.Session.PollUsersAsync();
                rig.Server.Expect(SessionCodec.OpUserPollRequest);
                rig.Server.Send(SessionCodec.OpUserPoll, PollBody(4, 5));
                Assert.Equal(4, (await again).Shards[0].Id);
            }
        }

        [Fact]
        public async Task ARequestCanBeCancelled()
        {
            using (Rig rig = await LoggedIn())
            using (CancellationTokenSource cancel = new CancellationTokenSource())
            {
                Task<UserPoll> poll = rig.Session.PollUsersAsync(cancel.Token);
                rig.Server.Expect(SessionCodec.OpUserPollRequest);
                cancel.Cancel();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => poll);
                // the gate is free again
                Task<UserPoll> next = rig.Session.PollUsersAsync();
                rig.Server.Expect(SessionCodec.OpUserPollRequest);
                rig.Server.Send(SessionCodec.OpUserPoll, PollBody(1, 1));
                await next;
            }
        }

        [Fact]
        public async Task ALostLinkFailsAWaitingRequest()
        {
            using (Rig rig = await LoggedIn())
            {
                Task<UserPoll> poll = rig.Session.PollUsersAsync();
                rig.Server.Expect(SessionCodec.OpUserPollRequest);
                rig.Server.Close();
                await Assert.ThrowsAsync<IOException>(() => poll);
                Assert.False(rig.Session.IsConnected);
                await Assert.ThrowsAsync<IOException>(() => rig.Session.PollUsersAsync());
            }
        }

        [Fact]
        public async Task DisposeFailsAWaitingRequest()
        {
            Rig rig = await LoggedIn();
            Task<UserPoll> poll = rig.Session.PollUsersAsync();
            rig.Server.Expect(SessionCodec.OpUserPollRequest);
            rig.Session.Dispose();
            await Assert.ThrowsAsync<IOException>(() => poll);
        }

        [Fact]
        public async Task AMalformedAnswerIsAnInvalidDataException()
        {
            using (Rig rig = await LoggedIn())
            {
                Task<UserPoll> poll = rig.Session.PollUsersAsync();
                rig.Server.Expect(SessionCodec.OpUserPollRequest);
                rig.Server.Send(SessionCodec.OpUserPoll, 0x01, 0x02);
                await Assert.ThrowsAsync<InvalidDataException>(() => poll);
            }
        }

        [Fact]
        public async Task AMassiveMessageIsDeliveredUnderItsInnerOpcode()
        {
            using (Rig rig = await LoggedIn())
            {
                TaskCompletionSource<Packet> got = new TaskCompletionSource<Packet>(TaskCreationOptions.RunContinuationsAsynchronously);
                using (rig.Session.On(0xb778, p => got.TrySetResult(p)))
                {
                    byte[] payload = Enumerable.Range(0, 25).Select(i => (byte)i).ToArray();
                    List<Packet> parts = Massive.Build(0xb778, payload, 10);
                    Assert.Equal(4, parts.Count);        // an announce and three data frames
                    rig.Server.Send(parts[0]);
                    rig.Server.Send(SessionCodec.OpKeepAlive);   // an ordinary frame between the parts
                    foreach (Packet part in parts.Skip(1))
                    {
                        rig.Server.Send(part);
                    }
                    Packet whole = await got.Task.WaitAsync(TimeSpan.FromSeconds(5));
                    Assert.Equal(0xb778, whole.Opcode);
                    Assert.Equal(payload, whole.Body);
                    Assert.Equal(0, rig.Session.MultipartDrops);
                }
            }
        }

        [Fact]
        public async Task AShardRelayIsSentAndItsReplyIsDeliveredUnderTheModulesOpcode()
        {
            using (Rig rig = await LoggedIn())
            {
                TaskCompletionSource<Packet> got = new TaskCompletionSource<Packet>(TaskCreationOptions.RunContinuationsAsynchronously);
                using (rig.Session.On(0xb779, p => got.TrySetResult(p)))
                {
                    await rig.Session.SendToShardAsync(5, new Packet { Opcode = 0x7779, Body = new byte[] { 0xaa, 0xbb } });
                    Packet relay = rig.Server.Expect(SessionCodec.OpShardRelay);
                    Assert.Equal(new byte[] { 0x05, 0x00, 0x79, 0x77, 0xaa, 0xbb }, relay.Body);

                    rig.Server.Send(SessionCodec.OpShardReply, 0x01, 0x79, 0xb7, 0x42);
                    Packet reply = await got.Task.WaitAsync(TimeSpan.FromSeconds(5));
                    Assert.Equal(0xb779, reply.Opcode);
                    Assert.Equal(new byte[] { 0x42 }, reply.Body);
                }

                // a failure (first byte 2) stays a 0xB203
                rig.Server.Send(SessionCodec.OpShardReply, 0x02, 0x05, 0x00, 0x79, 0x77);
                Packet failure = await WaitForUnhandled(rig.Session, SessionCodec.OpShardReply);
                Assert.Equal(new byte[] { 0x02, 0x05, 0x00, 0x79, 0x77 }, failure.Body);
            }
        }

        [Fact]
        public async Task ARequestToAShardReturnsTheModulesAnswer()
        {
            using (Rig rig = await LoggedIn())
            {
                Task<Packet> request = rig.Session.RequestFromShardAsync(5, new Packet { Opcode = 0x7779, Body = new byte[] { 0xaa } }, 0xb779);
                Packet relay = rig.Server.Expect(SessionCodec.OpShardRelay);
                Assert.Equal(new byte[] { 0x05, 0x00, 0x79, 0x77, 0xaa }, relay.Body);
                rig.Server.Send(SessionCodec.OpShardReply, 0x01, 0x79, 0xb7, 0x42);
                Packet answer = await request.WaitAsync(TimeSpan.FromSeconds(5));
                Assert.Equal(0xb779, answer.Opcode);
                Assert.Equal(new byte[] { 0x42 }, answer.Body);
            }
        }

        [Fact]
        public async Task AFailedRelayEndsOnlyTheRequestItBelongsTo()
        {
            using (Rig rig = await LoggedIn())
            {
                Task<Packet> lost = rig.Session.RequestFromShardAsync(99, new Packet { Opcode = 0x7779 }, 0xb779);
                rig.Server.Expect(SessionCodec.OpShardRelay);
                Task<Packet> other = rig.Session.RequestFromShardAsync(5, new Packet { Opcode = 0x777a }, 0xb77a);
                rig.Server.Expect(SessionCodec.OpShardRelay);

                rig.Server.Send(SessionCodec.OpShardReply, 0x02, 0x63, 0x00, 0x79, 0x77);
                ShardRelayException e = await Assert.ThrowsAsync<ShardRelayException>(() => lost.WaitAsync(TimeSpan.FromSeconds(5)));
                Assert.Equal(99, e.ShardBodyId);
                Assert.Equal(0x7779, e.InnerOpcode);
                Assert.False(other.IsCompleted);
                rig.Server.Send(SessionCodec.OpShardReply, 0x01, 0x7a, 0xb7);
                Assert.Equal(0xb77a, (await other.WaitAsync(TimeSpan.FromSeconds(5))).Opcode);

                // the next request with the same answer opcode is not stuck behind the failed one
                Task<Packet> again = rig.Session.RequestFromShardAsync(5, new Packet { Opcode = 0x7779 }, 0xb779);
                rig.Server.Expect(SessionCodec.OpShardRelay);
                rig.Server.Send(SessionCodec.OpShardReply, 0x01, 0x79, 0xb7);
                Assert.Equal(0xb779, (await again.WaitAsync(TimeSpan.FromSeconds(5))).Opcode);
            }
        }

        [Fact]
        public async Task TwoMassiveRequestsDoNotMixTheirParts()
        {
            using (Rig rig = await LoggedIn())
            {
                byte[] a = Enumerable.Repeat((byte)0xaa, 9000).ToArray(), b = Enumerable.Repeat((byte)0xbb, 9000).ToArray();
                Task<Packet> first = rig.Session.RequestMassiveAsync(new Packet { Opcode = 0x7701, Body = a }, 0xb701);
                Task<Packet> second = rig.Session.RequestMassiveAsync(new Packet { Opcode = 0x7702, Body = b }, 0xb702);
                for (int i = 0; i < 2; i++)
                {
                    Multipart message = new Multipart();
                    for (int part = 0; part < 4; part++)   // the announce and three parts
                    {
                        Assert.True(message.Feed(rig.Server.Expect(Multipart.Opcode)));
                    }
                    Assert.True(message.Complete);
                    Packet whole = message.Take();
                    Assert.Equal(whole.Opcode == 0x7701 ? a : b, whole.Body);
                    rig.Server.Send((ushort)(whole.Opcode + 0x4000), 0x01);
                }
                Assert.Equal(0xb701, (await first.WaitAsync(TimeSpan.FromSeconds(5))).Opcode);
                Assert.Equal(0xb702, (await second.WaitAsync(TimeSpan.FromSeconds(5))).Opcode);
            }
        }

        [Fact]
        public async Task AnEmptyPacketIsNotSent()
        {
            using (Rig rig = await LoggedIn())
            {
                await Assert.ThrowsAsync<ArgumentException>(() => rig.Session.RequestFromShardAsync(5, new Packet(), 0xb779));
                await Assert.ThrowsAsync<ArgumentException>(() => rig.Session.SendToShardAsync(5, new Packet()));
                await Assert.ThrowsAsync<ArgumentException>(() => rig.Session.SendAsync(new Packet()));
                await Assert.ThrowsAsync<ArgumentException>(() => rig.Session.RequestMassiveAsync(new Packet(), 0xb779));
            }
        }

        [Fact]
        public async Task AMessageNobodyWaitsForCanBeTakenOnce()
        {
            using (Rig rig = await LoggedIn())
            {
                rig.Server.Send(0x2005, 0x01, 0x02);
                Packet push = await WaitForUnhandled(rig.Session, 0x2005);
                Assert.Equal(new byte[] { 0x01, 0x02 }, push.Body);
                Assert.False(rig.Session.TryTakeUnhandled(0x2005, out _));
            }
        }

        [Fact]
        public async Task ADisposedHandlerIsNotCalledAgain()
        {
            using (Rig rig = await LoggedIn())
            {
                int calls = 0;
                IDisposable registration = rig.Session.On(0xb780, p => Interlocked.Increment(ref calls));
                rig.Server.Send(0xb780);
                await WaitForCalls(() => Volatile.Read(ref calls) == 1);
                registration.Dispose();
                rig.Server.Send(0xb780);
                Packet unhandled = await WaitForUnhandled(rig.Session, 0xb780);
                Assert.Empty(unhandled.Body);
                Assert.Equal(1, Volatile.Read(ref calls));
            }
        }

        [Fact]
        public async Task AThrowingHandlerDoesNotStopTheSession()
        {
            using (Rig rig = await LoggedIn())
            {
                using (rig.Session.On(0xb781, p => throw new InvalidOperationException("handler failed")))
                {
                    rig.Server.Send(0xb781);
                    Task<UserPoll> poll = rig.Session.PollUsersAsync();
                    rig.Server.Expect(SessionCodec.OpUserPollRequest);
                    rig.Server.Send(SessionCodec.OpUserPoll, PollBody(1, 1));
                    await poll;
                }
            }
        }

        [Fact]
        public async Task TheHandshakeRunsAgainstAServerAndTheLoginFollows()
        {
            (PipeTransport client, PipeTransport serverEnd) = PipeTransport.CreatePair();
            ServerPeer server = new ServerPeer(serverEnd);
            using (SmcSession session = new SmcSession(client, new SmcSessionOptions { RequestArchitecture = false }))
            {
                Task<LoginError> login = session.LoginAsync("operator", "pa55word");

                ServerHandshakeState state = SroSecurity.GenerateServerHandshake();
                SroSecurity security = new SroSecurity();
                security.BeginServerHandshake(state);
                server.Send(new Packet
                {
                    Opcode = SessionCodec.OpHandshake,
                    Body = SroSecurity.BuildHandshakeSetup(0x0e, 0x01020304, 0x05060708, new byte[8], SroSecurity.ServerMaterial20(state))
                });
                Packet response = server.Expect(SessionCodec.OpHandshake);
                Assert.Equal(12, response.Body.Length);
                byte[] signature = new byte[8];
                Assert.True(security.AcceptClientResponse(response.Body, signature));
                server.Send(new Packet { Opcode = SessionCodec.OpHandshake, Body = new byte[] { 0x10 }.Concat(signature).ToArray() });
                server.Expect(SessionCodec.OpHandshakeAck);

                server.Expect(SessionCodec.OpIdent);
                server.Send(SessionCodec.OpIdent, GlobalManagerIdent);
                server.Expect(SessionCodec.OpLogin);
                server.Send(SessionCodec.OpLoginResult, 0x01);
                Assert.Equal(LoginError.None, await login);
            }
        }

        [Fact]
        public async Task AWrongServerProofFailsTheHandshake()
        {
            (PipeTransport client, PipeTransport serverEnd) = PipeTransport.CreatePair();
            ServerPeer server = new ServerPeer(serverEnd);
            using (SmcSession session = new SmcSession(client, new SmcSessionOptions()))
            {
                Task<LoginError> login = session.LoginAsync("operator", "pa55word");
                ServerHandshakeState state = SroSecurity.GenerateServerHandshake();
                server.Send(new Packet
                {
                    Opcode = SessionCodec.OpHandshake,
                    Body = SroSecurity.BuildHandshakeSetup(0x0e, 1, 2, new byte[8], SroSecurity.ServerMaterial20(state))
                });
                server.Expect(SessionCodec.OpHandshake);
                server.Send(new Packet { Opcode = SessionCodec.OpHandshake, Body = new byte[9] { 0x10, 1, 2, 3, 4, 5, 6, 7, 8 } });
                Assert.Equal(LoginError.Transport, await login);
            }
        }

        [Fact]
        public async Task NothingIsLoggedAndTheLinkIsSilentAboutCredentials()
        {
            List<string> messages = new List<string>();
            NetLogSink? before = NetLog.GetSink();
            NetLog.SetSink((level, message) => { lock (messages) { messages.Add(message); } });
            try
            {
                using (Rig rig = await LoggedIn())
                {
                    Task<UserPoll> poll = rig.Session.PollUsersAsync();
                    rig.Server.Expect(SessionCodec.OpUserPollRequest);
                    rig.Server.Send(SessionCodec.OpUserPoll, PollBody(1, 1));
                    await poll;
                }
            }
            finally
            {
                NetLog.SetSink(before);
            }
            lock (messages)
            {
                Assert.DoesNotContain(messages, m => m.Contains("pa55word") || m.Contains("operator") || m.Contains(Md5.Hex("pa55word")));
            }
        }

        private static async Task<Packet> WaitForUnhandled(SmcSession session, ushort opcode)
        {
            for (int i = 0; i < 100; i++)
            {
                if (session.TryTakeUnhandled(opcode, out Packet? packet))
                {
                    return packet;
                }
                await Task.Delay(50);
            }
            throw new Xunit.Sdk.XunitException("no message 0x" + opcode.ToString("x4") + " arrived");
        }

        private static async Task WaitForCalls(Func<bool> done)
        {
            for (int i = 0; i < 100 && !done(); i++)
            {
                await Task.Delay(50);
            }
            Assert.True(done());
        }
    }
}
