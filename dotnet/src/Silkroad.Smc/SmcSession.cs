using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using Silkroad.Net;

namespace Silkroad.Smc
{
    /// <summary>
    /// The console's session with the GlobalManager: security handshake, operator login, keep-alive, the shard relay
    /// and reassembly of "massive" (0x600D) messages. Plugin codecs sit on top of <see cref="SendAsync"/>,
    /// <see cref="RequestAsync"/> and <see cref="On"/>.
    /// <para>
    /// A session is used in this order: <see cref="ConnectAsync"/> (or the constructor with your own transport), then
    /// <see cref="LoginAsync"/> once, then any number of requests from any thread. Frames are read by one background
    /// thread that starts with the login; handlers registered with <see cref="On"/> run on that thread and must not
    /// block. An exception thrown by a handler is dropped.
    /// </para>
    /// <para>
    /// The session never logs, and it never keeps the password: it is hashed inside <see cref="LoginAsync"/> and only
    /// the hash is sent.
    /// </para>
    /// </summary>
    public sealed class SmcSession : IDisposable
    {
        private enum FrameStatus
        {
            Ok,
            Timeout,
            Closed,
            Cancelled
        }

        private readonly IByteTransport _transport;
        private readonly SmcSessionOptions _options;
        private readonly SroSecurity _security = new SroSecurity();
        private readonly object _sendLock = new object();
        private readonly object _stateLock = new object();
        private readonly CancellationTokenSource _lifetime = new CancellationTokenSource();
        private readonly CancellationToken _lifetimeToken;
        private readonly Multipart _multipart = new Multipart();
        private readonly Dictionary<ushort, Action<Packet>> _handlers = new Dictionary<ushort, Action<Packet>>();
        private readonly Dictionary<ushort, Packet> _unhandled = new Dictionary<ushort, Packet>();
        private readonly Dictionary<ushort, TaskCompletionSource<Packet>> _pending = new Dictionary<ushort, TaskCompletionSource<Packet>>();
        private readonly Dictionary<ushort, (ushort Body, ushort Inner)> _relays = new Dictionary<ushort, (ushort Body, ushort Inner)>();   // the pending requests that went through a relay
        private readonly ConcurrentDictionary<ushort, SemaphoreSlim> _gates = new ConcurrentDictionary<ushort, SemaphoreSlim>();

        private bool _secured;                      // frames are stamped with the negotiated count and crc (under _sendLock)
        private volatile bool _connected = true;
        private volatile bool _loggedIn;
        private volatile bool _keepAliveArmed;      // only once the login has gone out, as in the retail console
        private int _disposed;
        private int _loginStarted;
        private long _lastSendMs;
        private int _multipartDrops;
        private volatile Architecture? _latestArchitecture;

        private Packet? _loginRequest;              // under _stateLock: set while a login is in progress
        private bool _loginSent;
        private bool _loginCompleted;
        private TaskCompletionSource<LoginError>? _loginDone;

        /// <summary>Creates a session on a connected transport. The session owns the transport and disposes it.</summary>
        public SmcSession(IByteTransport transport, SmcSessionOptions? options = null)
        {
            _transport = transport ?? throw new ArgumentNullException(nameof(transport));
            _options = options ?? new SmcSessionOptions();
            Target = _options.Target;
            _lifetimeToken = _lifetime.Token;
            _lastSendMs = NowMs();
        }

        /// <summary>
        /// Connects to the GlobalManager at <paramref name="host"/>:<paramref name="port"/> over TCP. The connect itself
        /// cannot be interrupted once it has started. Throws <see cref="IOException"/> when no address answers.
        /// </summary>
        public static async Task<SmcSession> ConnectAsync(string host, ushort port, SmcSessionOptions? options = null,
            CancellationToken cancellationToken = default)
        {
            if (host == null)
            {
                throw new ArgumentNullException(nameof(host));
            }
            Connector connector = new Connector();
            try
            {
                bool connected = await Task.Run(() => connector.Connect(host, port), cancellationToken).ConfigureAwait(false);
                if (!connected)
                {
                    throw new IOException("Could not connect to " + host + ":" + port + ".");
                }
                cancellationToken.ThrowIfCancellationRequested();
            }
            catch
            {
                connector.Dispose();
                throw;
            }
            return new SmcSession(connector, options);
        }

        /// <summary>The game build this session talks to (<see cref="SmcSessionOptions.Target"/>).</summary>
        public SmcTarget Target { get; }

        /// <summary>True until the connection is lost or the session is disposed.</summary>
        public bool IsConnected => _connected;

        /// <summary>True after a successful <see cref="LoginAsync"/>.</summary>
        public bool IsLoggedIn => _loggedIn;

        /// <summary>
        /// The architecture of the last 0xB002 answer, or null before the first. The console asks for it right after the
        /// login (<see cref="SmcSessionOptions.RequestArchitecture"/>).
        /// </summary>
        public Architecture? LatestArchitecture => _latestArchitecture;

        /// <summary>Massive-message frames refused plus half-built messages discarded.</summary>
        public int MultipartDrops => Volatile.Read(ref _multipartDrops);

        /// <summary>
        /// Runs the handshake, identifies the console, answers the GlobalManager's ident with the login and waits for the
        /// result. Returns the result instead of throwing for every outcome the server or the network causes
        /// (<see cref="LoginError.Timeout"/>, <see cref="LoginError.Transport"/>, ...). Throws
        /// <see cref="OperationCanceledException"/> when <paramref name="cancellationToken"/> is cancelled, and
        /// <see cref="InvalidOperationException"/> when a login was already started on this session. A user name or
        /// password longer than <see cref="SessionCodec.MaxCredentialBytes"/> bytes is <see cref="LoginError.BadCredentials"/>
        /// without any traffic. Text outside ASCII needs <see cref="SmcSessionOptions.CredentialEncoding"/>; without it an
        /// <see cref="ArgumentException"/> is thrown.
        /// </summary>
        public async Task<LoginError> LoginAsync(string user, string password, CancellationToken cancellationToken = default)
        {
            if (Target != SmcTarget.Vsro)
            {
                return LoginError.UnsupportedTarget;
            }
            Packet login = SessionCodec.BuildLoginRequest(user, password, _options.CredentialEncoding);
            if (login.Opcode == 0)
            {
                return LoginError.BadCredentials;
            }
            if (Interlocked.Exchange(ref _loginStarted, 1) != 0)
            {
                throw new InvalidOperationException("A login was already started on this session.");
            }

            long deadline = DeadlineAfter(_options.LoginTimeout);
            LoginError outcome;
            using (CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _lifetimeToken))
            {
                CancellationToken ct = linked.Token;
                outcome = await Task.Run(() => HandshakeAndIdent(deadline, ct), ct).ConfigureAwait(false);
                if (outcome == LoginError.None)
                {
                    TaskCompletionSource<LoginError> done = new TaskCompletionSource<LoginError>(TaskCreationOptions.RunContinuationsAsynchronously);
                    lock (_stateLock)
                    {
                        _loginRequest = login;
                        _loginDone = done;
                    }
                    _ = Task.Factory.StartNew(ReaderLoop, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);

                    try
                    {
                        int remaining = (int)Math.Max(0, Math.Min(deadline - NowMs(), int.MaxValue));
                        Task first = await Task.WhenAny(done.Task, Task.Delay(remaining, ct)).ConfigureAwait(false);
                        if (first == done.Task)
                        {
                            outcome = done.Task.Result;
                        }
                        else
                        {
                            ct.ThrowIfCancellationRequested();
                            outcome = LoginError.Timeout;
                        }
                    }
                    finally
                    {
                        lock (_stateLock)
                        {
                            _loginRequest = null;   // a late ident must not send the credentials of a login that was given up
                        }
                    }
                }
            }

            _loggedIn = outcome == LoginError.None;
            if (_loggedIn && _options.RequestArchitecture)
            {
                await StartArchitectureRequestAsync().ConfigureAwait(false);
            }
            return outcome;
        }

        /// <summary>Sends one message as plugin traffic (this restarts the keep-alive idle time). Throws <see cref="IOException"/> when the link is gone.</summary>
        public async Task SendAsync(Packet packet, CancellationToken cancellationToken = default)
        {
            CheckBuilt(packet, nameof(packet));
            if (!await Task.Run(() => SendFrame(packet, true), cancellationToken).ConfigureAwait(false))
            {
                throw new IOException("The packet was not sent: the connection is closed or the body is too long.");
            }
        }

        /// <summary>
        /// Asks the GlobalManager to forward <paramref name="inner"/> to the module with the ServerBody id
        /// <paramref name="shardBodyId"/>: opcode 0x7203, body [u16 body id][u16 inner opcode][inner body]. The module's reply
        /// comes back under its own opcode.
        /// </summary>
        public async Task SendToShardAsync(ushort shardBodyId, Packet inner, CancellationToken cancellationToken = default)
        {
            Packet relay = BuildRelay(shardBodyId, inner);
            if (!await Task.Run(() => SendFrame(relay, false), cancellationToken).ConfigureAwait(false))
            {
                throw new IOException("The packet was not sent: the connection is closed or the body is too long.");
            }
        }

        /// <summary>
        /// Sends <paramref name="request"/> and waits for the message with <paramref name="answerOpcode"/>. Only one request
        /// per answer opcode is in flight: a second one waits until the first has its answer, times out or is cancelled.
        /// Requests for different answer opcodes do not wait for each other. Throws <see cref="TimeoutException"/> when no
        /// answer arrives within <see cref="SmcSessionOptions.RequestTimeout"/> and <see cref="IOException"/> when the link is lost.
        /// The protocol has no request id, so an answer that arrives after its request timed out or was cancelled can be taken for
        /// the answer of the next request with the same answer opcode. After a timeout, check that the answer is the one you
        /// asked for, or open a new session before you act on it.
        /// </summary>
        public async Task<Packet> RequestAsync(Packet request, ushort answerOpcode, CancellationToken cancellationToken = default)
        {
            Task<Packet> answer = await BeginRequestAsync(request, answerOpcode, true, cancellationToken).ConfigureAwait(false);
            return await answer.ConfigureAwait(false);
        }

        /// <summary>
        /// Sends <paramref name="inner"/> to the module with the ServerBody id <paramref name="shardBodyId"/> (see
        /// <see cref="SendToShardAsync"/>) and waits for its answer, which has the opcode <paramref name="answerOpcode"/>. Waiting,
        /// timeouts and late answers work as in <see cref="RequestAsync"/>. Throws <see cref="ShardRelayException"/> at once when
        /// the GlobalManager reports that it cannot reach that module.
        /// </summary>
        public async Task<Packet> RequestFromShardAsync(ushort shardBodyId, Packet inner, ushort answerOpcode, CancellationToken cancellationToken = default)
        {
            Packet relay = BuildRelay(shardBodyId, inner);
            Task<Packet> answer = await BeginRequestAsync(() => SendFrame(relay, false), answerOpcode, cancellationToken, (shardBodyId, inner.Opcode)).ConfigureAwait(false);
            return await answer.ConfigureAwait(false);
        }

        /// <summary>
        /// Sends <paramref name="inner"/> as a multi-part ("massive", 0x600D) message. No other message goes out between its
        /// parts. Throws <see cref="IOException"/> when the link is gone.
        /// </summary>
        public async Task SendMassiveAsync(Packet inner, CancellationToken cancellationToken = default)
        {
            IReadOnlyList<Packet> frames = BuildMassive(inner);
            if (!await Task.Run(() => SendFrames(frames), cancellationToken).ConfigureAwait(false))
            {
                throw new IOException("The message was not sent: the connection is closed.");
            }
        }

        /// <summary>
        /// Sends <paramref name="inner"/> as a multi-part message and waits for the message with
        /// <paramref name="answerOpcode"/>, as <see cref="RequestAsync"/> does. A punishment (0x7408) is sent this way.
        /// </summary>
        public async Task<Packet> RequestMassiveAsync(Packet inner, ushort answerOpcode, CancellationToken cancellationToken = default)
        {
            IReadOnlyList<Packet> frames = BuildMassive(inner);
            Task<Packet> answer = await BeginRequestAsync(() => SendFrames(frames), answerOpcode, cancellationToken).ConfigureAwait(false);
            return await answer.ConfigureAwait(false);
        }

        /// <summary>Requests the server architecture (0x7002 / 0xB002). Throws <see cref="InvalidDataException"/> for an answer that does not decode.</summary>
        public async Task<Architecture> GetArchitectureAsync(CancellationToken cancellationToken = default)
        {
            Task<Packet> answerTask = await BeginRequestAsync(SessionCodec.BuildArchitectureRequest(), SessionCodec.OpArchitecture, false, cancellationToken).ConfigureAwait(false);
            Packet answer = await answerTask.ConfigureAwait(false);
            if (!SessionCodec.TryParseArchitecture(answer, out Architecture? architecture, out string? error))
            {
                throw new InvalidDataException("The architecture answer is malformed: " + error);
            }
            return architecture;
        }

        /// <summary>Requests the concurrent-user counts (0x7204 / 0xB204). Throws <see cref="InvalidDataException"/> for an answer that does not decode.</summary>
        public async Task<UserPoll> PollUsersAsync(CancellationToken cancellationToken = default)
        {
            Task<Packet> answerTask = await BeginRequestAsync(SessionCodec.BuildUserPollRequest(), SessionCodec.OpUserPoll, false, cancellationToken).ConfigureAwait(false);
            Packet answer = await answerTask.ConfigureAwait(false);
            if (!SessionCodec.TryParseUserPoll(answer, out UserPoll? poll, out string? error))
            {
                throw new InvalidDataException("The concurrent-user answer is malformed: " + error);
            }
            return poll;
        }

        /// <summary>
        /// Registers the handler of a received opcode (a reassembled massive message is delivered under its inner opcode,
        /// a relay reply under the module's opcode). There is one handler per opcode: a second call replaces the first.
        /// Dispose the result to remove the handler. A message that a request is waiting for goes to the request.
        /// </summary>
        public IDisposable On(ushort opcode, Action<Packet> handler)
        {
            if (handler == null)
            {
                throw new ArgumentNullException(nameof(handler));
            }
            lock (_stateLock)
            {
                _handlers[opcode] = handler;
            }
            return new HandlerRegistration(this, opcode, handler);
        }

        /// <summary>
        /// Takes the last message that arrived for <paramref name="opcode"/> while nothing was waiting for it (for example
        /// the 0x2005 push right after the login). False when there is none.
        /// </summary>
        public bool TryTakeUnhandled(ushort opcode, [NotNullWhen(true)] out Packet? packet)
        {
            lock (_stateLock)
            {
                if (_unhandled.TryGetValue(opcode, out packet))
                {
                    _unhandled.Remove(opcode);
                    return true;
                }
            }
            packet = null;
            return false;
        }

        /// <summary>Closes the connection. Requests that wait for an answer fail with <see cref="IOException"/>.</summary>
        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }
            _connected = false;
            _lifetime.Cancel();
            _transport.Dispose();
            MarkDead();
        }

        // ---- sending ----

        // Every frame goes out here, one at a time (the count byte generator is shared). markIdle: restart the keep-alive
        // idle time. Retail restarts it only for plugin traffic and for the keep-alive itself; the ident, the login, the
        // relay and the two session polls do not.
        private bool SendFrame(Packet packet, bool markIdle)
        {
            lock (_sendLock)
            {
                if (!_connected)
                {
                    return false;
                }
                byte[] frame = packet.Frame(_secured ? _security : null, false);
                if (frame.Length == 0)
                {
                    return false;   // body over Packet.MaxBodySize
                }
                if (!_transport.SendAll(frame))
                {
                    _connected = false;
                    return false;
                }
                if (markIdle)
                {
                    Volatile.Write(ref _lastSendMs, NowMs());
                }
                return true;
            }
        }

        private bool SendFrames(IReadOnlyList<Packet> frames)
        {
            lock (_sendLock)
            {
                foreach (Packet frame in frames)
                {
                    if (!SendFrame(frame, true))
                    {
                        return false;
                    }
                }
                return true;
            }
        }

        private static Packet BuildRelay(ushort shardBodyId, Packet inner)
        {
            CheckBuilt(inner, nameof(inner));
            return new Packet
            {
                Opcode = SessionCodec.OpShardRelay,
                Body = new BodyWriter().U16(shardBodyId).U16(inner.Opcode).Bytes(inner.Body).ToArray()
            };
        }

        private static IReadOnlyList<Packet> BuildMassive(Packet inner)
        {
            CheckBuilt(inner, nameof(inner));
            IReadOnlyList<Packet> frames = SessionCodec.BuildMassiveFrames(inner);
            if (frames.Count == 0)
            {
                throw new ArgumentException("The message is too long.", nameof(inner));
            }
            return frames;
        }

        private static void CheckBuilt(Packet packet, string parameter)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(parameter);
            }
            if (packet.Opcode == 0)
            {
                throw new ArgumentException("The message is an empty packet (a builder refused its input).", parameter);
            }
        }

        private void MaybeKeepAlive()
        {
            TimeSpan idle = _options.KeepAliveIdle;
            if (idle <= TimeSpan.Zero || !_connected || !_keepAliveArmed)
            {
                return;
            }
            if (NowMs() - Volatile.Read(ref _lastSendMs) >= (long)idle.TotalMilliseconds)
            {
                SendFrame(SessionCodec.BuildKeepAlive(), true);
            }
        }

        // ---- requests ----

        // Takes the gate of the answer opcode, registers the waiter and sends. The returned task completes with the
        // answer; it releases the gate when it finishes.
        private Task<Task<Packet>> BeginRequestAsync(Packet request, ushort answerOpcode, bool markIdle, CancellationToken ct)
        {
            CheckBuilt(request, nameof(request));
            return BeginRequestAsync(() => SendFrame(request, markIdle), answerOpcode, ct);
        }

        private async Task<Task<Packet>> BeginRequestAsync(Func<bool> send, ushort answerOpcode, CancellationToken ct, (ushort Body, ushort Inner)? relay = null)
        {
            SemaphoreSlim gate = _gates.GetOrAdd(answerOpcode, _ => new SemaphoreSlim(1, 1));
            await gate.WaitAsync(ct).ConfigureAwait(false);
            TaskCompletionSource<Packet> waiter = new TaskCompletionSource<Packet>(TaskCreationOptions.RunContinuationsAsynchronously);
            try
            {
                lock (_stateLock)
                {
                    if (!_connected)
                    {
                        throw new IOException("The connection to the GlobalManager is closed.");
                    }
                    _pending[answerOpcode] = waiter;
                    if (relay != null)
                    {
                        _relays[answerOpcode] = relay.Value;
                    }
                }
                if (!await Task.Run(send, ct).ConfigureAwait(false))
                {
                    throw new IOException("The request was not sent: the connection is closed or the body is too long.");
                }
            }
            catch
            {
                Unregister(answerOpcode, waiter);
                gate.Release();
                throw;
            }
            return WaitForAnswerAsync(waiter, answerOpcode, gate, ct);
        }

        private async Task<Packet> WaitForAnswerAsync(TaskCompletionSource<Packet> waiter, ushort answerOpcode, SemaphoreSlim gate, CancellationToken ct)
        {
            try
            {
                using (CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(ct, _lifetimeToken))
                {
                    Task first = await Task.WhenAny(waiter.Task, Task.Delay(_options.RequestTimeout, linked.Token)).ConfigureAwait(false);
                    linked.Cancel();   // stops the delay timer
                    if (first == waiter.Task)
                    {
                        return await waiter.Task.ConfigureAwait(false);
                    }
                    ct.ThrowIfCancellationRequested();
                    if (_lifetimeToken.IsCancellationRequested)
                    {
                        throw new IOException("The session was closed.");
                    }
                    throw new TimeoutException("No answer with opcode 0x" + answerOpcode.ToString("x4") + " arrived in time.");
                }
            }
            finally
            {
                Unregister(answerOpcode, waiter);
                gate.Release();
            }
        }

        private void Unregister(ushort answerOpcode, TaskCompletionSource<Packet> waiter)
        {
            lock (_stateLock)
            {
                if (_pending.TryGetValue(answerOpcode, out TaskCompletionSource<Packet>? current) && current == waiter)
                {
                    _pending.Remove(answerOpcode);
                    _relays.Remove(answerOpcode);
                }
            }
        }

        // The retail console asks for the architecture right after a login. The request goes through the same gate as
        // GetArchitectureAsync, so a later caller waits for this answer. Nobody awaits it: the answer is stored in
        // LatestArchitecture when it arrives, and a failure here is not an error of the login.
        private async Task StartArchitectureRequestAsync()
        {
            try
            {
                Task<Packet> answer = await BeginRequestAsync(SessionCodec.BuildArchitectureRequest(), SessionCodec.OpArchitecture, false, _lifetimeToken).ConfigureAwait(false);
                _ = ObserveAsync(answer);
            }
            catch (Exception)
            {
                // The link died or the session was closed: the caller finds out with its next request.
            }
        }

        private static async Task ObserveAsync(Task<Packet> answer)
        {
            try
            {
                await answer.ConfigureAwait(false);
            }
            catch (Exception)
            {
                // Timeout or a lost link: nothing to report.
            }
        }

        // ---- receiving ----

        private LoginError HandshakeAndIdent(long deadline, CancellationToken ct)
        {
            try
            {
                if (_options.SecurityHandshake)
                {
                    LoginError error = Handshake(deadline, ct);
                    if (error != LoginError.None)
                    {
                        return error;
                    }
                }
                return SendFrame(SessionCodec.BuildIdentRequest(), false) ? LoginError.None : LoginError.Transport;
            }
            catch (Exception e) when (e is IOException || e is SocketException || e is ObjectDisposedException)
            {
                return LoginError.Transport;   // a transport that throws instead of returning false
            }
        }

        // Client side of the security handshake: the GlobalManager's hello, our response, its proof, our ack.
        private LoginError Handshake(long deadline, CancellationToken ct)
        {
            LoginError failure;
            if (!ReadFrameOrError(deadline, ct, out Packet hello, out failure))
            {
                return failure;
            }
            if (hello.Opcode != SessionCodec.OpHandshake)
            {
                return LoginError.Transport;
            }
            Packet ack = new Packet { Opcode = SessionCodec.OpHandshakeAck };
            if (hello.Body.Length == 1 && hello.Body[0] == 0x01)
            {
                return SendFrame(ack, true) ? LoginError.None : LoginError.Transport;   // the cleartext variant
            }
            if (!_security.BeginClientHandshake(hello.Body))
            {
                return LoginError.Transport;
            }
            Packet response = new Packet { Opcode = SessionCodec.OpHandshake, Body = _security.BuildClientResponse() };
            lock (_sendLock)
            {
                _secured = true;
            }
            if (!SendFrame(response, true))
            {
                return LoginError.Transport;
            }
            if (!ReadFrameOrError(deadline, ct, out Packet proof, out failure))
            {
                return failure;
            }
            if (proof.Opcode != SessionCodec.OpHandshake || proof.Body.Length != 9 || proof.Body[0] != 0x10 ||
                !_security.AcceptServerProof(new ReadOnlySpan<byte>(proof.Body, 1, 8)))
            {
                return LoginError.Transport;
            }
            return SendFrame(ack, true) ? LoginError.None : LoginError.Transport;
        }

        private bool ReadFrameOrError(long deadline, CancellationToken ct, out Packet packet, out LoginError error)
        {
            FrameStatus status = ReadFrame(deadline, ct, out packet);
            switch (status)
            {
                case FrameStatus.Ok:
                    error = LoginError.None;
                    return true;
                case FrameStatus.Timeout:
                    error = LoginError.Timeout;
                    return false;
                case FrameStatus.Cancelled:
                    ct.ThrowIfCancellationRequested();
                    error = LoginError.Transport;
                    return false;
                default:
                    error = LoginError.Transport;
                    return false;
            }
        }

        private void ReaderLoop()
        {
            try
            {
                while (_connected && !_lifetimeToken.IsCancellationRequested)
                {
                    MaybeKeepAlive();
                    if (!_transport.WaitReadable(200))
                    {
                        continue;
                    }
                    long frameDeadline = DeadlineAfter(_options.FrameTimeout);
                    if (ReadFrame(frameDeadline, _lifetimeToken, out Packet packet) != FrameStatus.Ok)
                    {
                        break;
                    }
                    Route(packet);
                }
            }
            catch (Exception)
            {
                // A transport that throws is a dead link.
            }
            finally
            {
                _connected = false;
                MarkDead();
            }
        }

        // Reads one frame. A started frame must finish by the deadline, so a peer that stalls half way is dropped.
        private FrameStatus ReadFrame(long deadline, CancellationToken ct, out Packet packet)
        {
            packet = new Packet();
            byte[] size = new byte[2];
            FrameStatus status = ReadBounded(size, 0, 2, deadline, ct);
            if (status != FrameStatus.Ok)
            {
                return status;
            }
            int raw = size[0] | (size[1] << 8);
            int rest = 4 + (raw & 0x7fff);
            if ((raw & 0x8000) != 0)
            {
                rest = (rest + 7) & ~7;   // an encrypted frame is padded to whole 8 byte blocks
            }
            byte[] frame = new byte[2 + rest];
            frame[0] = size[0];
            frame[1] = size[1];
            status = ReadBounded(frame, 2, rest, deadline, ct);
            if (status != FrameStatus.Ok)
            {
                return status;
            }
            if ((raw & 0x8000) != 0)
            {
                if (!_security.EncryptionReady)
                {
                    return FrameStatus.Closed;
                }
                packet = Packet.ParseEncrypted(frame, _security);
                return packet.Opcode != 0 ? FrameStatus.Ok : FrameStatus.Closed;
            }
            packet = Packet.Parse(frame);
            return FrameStatus.Ok;
        }

        // One byte per receive after a readable wait: frames are small, and a plain RecvAll of the whole rest would
        // block forever on a peer that sent half a frame.
        private FrameStatus ReadBounded(byte[] buffer, int offset, int count, long deadline, CancellationToken ct)
        {
            for (int i = 0; i < count; i++)
            {
                while (!_transport.WaitReadable(200))
                {
                    if (ct.IsCancellationRequested)
                    {
                        return FrameStatus.Cancelled;
                    }
                    if (NowMs() >= deadline)
                    {
                        return FrameStatus.Timeout;
                    }
                }
                if (!_transport.RecvAll(new Span<byte>(buffer, offset + i, 1)))
                {
                    return FrameStatus.Closed;
                }
            }
            return FrameStatus.Ok;
        }

        private void Route(Packet packet)
        {
            if (packet.Opcode == Multipart.Opcode)
            {
                int discardedBefore = _multipart.Discarded;
                bool accepted = _multipart.Feed(packet);
                if (!accepted)
                {
                    Interlocked.Increment(ref _multipartDrops);
                }
                int discarded = _multipart.Discarded - discardedBefore;
                if (discarded != 0)
                {
                    Interlocked.Add(ref _multipartDrops, discarded);
                }
                if (accepted && _multipart.Complete)
                {
                    Deliver(_multipart.Take());
                }
                return;
            }
            Deliver(packet);
        }

        private void Deliver(Packet packet)
        {
            // 0xB203 {u8 result, u16 inner opcode, payload} is a relayed module reply: it is delivered under the inner
            // opcode. Result 2 is a failure and stays 0xB203. A nested 0xB203 is not unwrapped again.
            if (packet.Opcode == SessionCodec.OpShardReply && packet.Body.Length >= 3 && packet.Body[0] != 0x02)
            {
                byte[] payload = new byte[packet.Body.Length - 3];
                Array.Copy(packet.Body, 3, payload, 0, payload.Length);
                DeliverPlain(new Packet { Opcode = (ushort)(packet.Body[1] | (packet.Body[2] << 8)), Body = payload });
                return;
            }
            DeliverPlain(packet);
        }

        private void DeliverPlain(Packet packet)
        {
            HandleLogin(packet);
            if (packet.Opcode == SessionCodec.OpArchitecture
                && SessionCodec.TryParseArchitecture(packet, out Architecture? architecture, out _))
            {
                _latestArchitecture = architecture;
            }

            TaskCompletionSource<Packet>? waiter;
            Action<Packet>? handler = null;
            lock (_stateLock)
            {
                if (TryTakeFailedRelay(packet, out TaskCompletionSource<Packet>? failed, out ShardRelayException? failure))
                {
                    failed.TrySetException(failure);
                    return;
                }
                if (_pending.TryGetValue(packet.Opcode, out waiter))
                {
                    _pending.Remove(packet.Opcode);
                    _relays.Remove(packet.Opcode);
                }
                else if (!_handlers.TryGetValue(packet.Opcode, out handler))
                {
                    _unhandled[packet.Opcode] = packet;
                }
            }
            if (waiter != null)
            {
                waiter.TrySetResult(packet);
            }
            else if (handler != null)
            {
                try
                {
                    handler(packet);
                }
                catch (Exception)
                {
                    // A handler must not stop the session.
                }
            }
        }

        // 0xB203 {02, u16 body id, u16 inner opcode}: ends the request that was relayed to that body, if one waits. Under _stateLock.
        private bool TryTakeFailedRelay(Packet packet, [NotNullWhen(true)] out TaskCompletionSource<Packet>? waiter, [NotNullWhen(true)] out ShardRelayException? failure)
        {
            waiter = null;
            failure = null;
            if (packet.Opcode != SessionCodec.OpShardReply || packet.Body.Length < 5 || packet.Body[0] != 0x02)
            {
                return false;
            }
            ushort body = (ushort)(packet.Body[1] | (packet.Body[2] << 8));
            ushort inner = (ushort)(packet.Body[3] | (packet.Body[4] << 8));
            foreach (KeyValuePair<ushort, (ushort Body, ushort Inner)> relay in _relays)
            {
                if (relay.Value.Body == body && relay.Value.Inner == inner && _pending.TryGetValue(relay.Key, out waiter))
                {
                    _pending.Remove(relay.Key);
                    _relays.Remove(relay.Key);
                    failure = new ShardRelayException(body, inner);
                    return true;
                }
            }
            waiter = null;
            return false;
        }

        // The login runs inside the reader: the peer's ident (GlobalManager) is answered with the login request, and the
        // 0xB001 that follows ends it.
        private void HandleLogin(Packet packet)
        {
            if (packet.Opcode == SessionCodec.OpIdent)
            {
                Packet? login;
                lock (_stateLock)
                {
                    login = _loginSent || _loginCompleted ? null : _loginRequest;
                }
                if (login == null)
                {
                    return;
                }
                if (SessionCodec.TryParseIdentName(packet, out string? name) && string.Equals(name, SessionCodec.ManagerName, StringComparison.OrdinalIgnoreCase) && SendFrame(login, false))
                {
                    lock (_stateLock)
                    {
                        _loginSent = true;
                    }
                    // Retail arms its keep-alive right after this send, and the idle time starts here.
                    Volatile.Write(ref _lastSendMs, NowMs());
                    _keepAliveArmed = true;
                }
                else
                {
                    CompleteLogin(LoginError.Transport);   // another peer, or the send failed: retail closes the session
                }
            }
            else if (packet.Opcode == SessionCodec.OpLoginResult)
            {
                bool sent;
                lock (_stateLock)
                {
                    sent = _loginSent;
                }
                if (sent)
                {
                    CompleteLogin(SessionCodec.ParseLoginResult(packet));
                }
            }
        }

        private void CompleteLogin(LoginError error)
        {
            TaskCompletionSource<LoginError>? done;
            lock (_stateLock)
            {
                if (_loginCompleted)
                {
                    return;
                }
                _loginCompleted = true;
                _loginRequest = null;
                done = _loginDone;
            }
            if (done != null)
            {
                done.TrySetResult(error);
            }
        }

        // The link is gone: whoever waits fails now instead of at its timeout.
        private void MarkDead()
        {
            List<TaskCompletionSource<Packet>> waiters;
            bool loginWaiting;
            lock (_stateLock)
            {
                waiters = new List<TaskCompletionSource<Packet>>(_pending.Values);
                _pending.Clear();
                _relays.Clear();
                loginWaiting = _loginDone != null;
            }
            foreach (TaskCompletionSource<Packet> waiter in waiters)
            {
                waiter.TrySetException(new IOException("The connection to the GlobalManager was lost."));
            }
            if (loginWaiting)
            {
                CompleteLogin(LoginError.Transport);
            }
        }

        // In double: the tick count times 1000 does not fit a long after some months of uptime with a 1 GHz clock.
        private static long NowMs() => (long)(Stopwatch.GetTimestamp() * (1000.0 / Stopwatch.Frequency));

        private static long DeadlineAfter(TimeSpan timeout) =>
            timeout == Timeout.InfiniteTimeSpan ? long.MaxValue : NowMs() + (long)timeout.TotalMilliseconds;

        private void RemoveHandler(ushort opcode, Action<Packet> handler)
        {
            lock (_stateLock)
            {
                if (_handlers.TryGetValue(opcode, out Action<Packet>? current) && current == handler)
                {
                    _handlers.Remove(opcode);
                }
            }
        }

        private sealed class HandlerRegistration : IDisposable
        {
            private readonly SmcSession _session;
            private readonly ushort _opcode;
            private readonly Action<Packet> _handler;

            public HandlerRegistration(SmcSession session, ushort opcode, Action<Packet> handler)
            {
                _session = session;
                _opcode = opcode;
                _handler = handler;
            }

            public void Dispose()
            {
                _session.RemoveHandler(_opcode, _handler);
            }
        }
    }
}
