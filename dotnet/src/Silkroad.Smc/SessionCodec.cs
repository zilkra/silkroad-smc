using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using Silkroad.Net;

namespace Silkroad.Smc
{
    /// <summary>
    /// The session messages the console and the GlobalManager exchange outside any plugin, as plain codecs: no
    /// connection is needed. The shared vectors in <c>vectors/&lt;game build&gt;/session.txt</c> pin every one of them.
    /// A builder that refuses its input returns an empty packet (opcode 0, nothing to send).
    /// </summary>
    public static class SessionCodec
    {
        /// <summary>Ident, both ways: the console sends its name, the GlobalManager answers with its own.</summary>
        public const ushort OpIdent = 0x2001;

        /// <summary>Keep-alive, empty body.</summary>
        public const ushort OpKeepAlive = 0x2002;

        /// <summary>Security handshake.</summary>
        public const ushort OpHandshake = 0x5000;

        /// <summary>Security handshake, last message of the console.</summary>
        public const ushort OpHandshakeAck = 0x9000;

        /// <summary>Login request.</summary>
        public const ushort OpLogin = 0x7001;

        /// <summary>Login answer.</summary>
        public const ushort OpLoginResult = 0xb001;

        /// <summary>Architecture request, empty body, sent once right after a successful login.</summary>
        public const ushort OpArchitectureRequest = 0x7002;

        /// <summary>Architecture answer: nine record lists.</summary>
        public const ushort OpArchitecture = 0xb002;

        /// <summary>Concurrent-user request, empty body.</summary>
        public const ushort OpUserPollRequest = 0x7204;

        /// <summary>Concurrent-user answer.</summary>
        public const ushort OpUserPoll = 0xb204;

        private const int MassivePartBytes = 4090;   // the size the retail servers use

        /// <summary>Relay of a message to a shard's module: [u16 target body id][u16 inner opcode][inner payload].</summary>
        public const ushort OpShardRelay = 0x7203;

        /// <summary>Answer of a relay: the module's reply, or a failure when the first byte is 2.</summary>
        public const ushort OpShardReply = 0xb203;

        /// <summary>The name the console announces itself with.</summary>
        public const string ConsoleName = "ServiceManager";

        /// <summary>The name the peer must announce for the login to be sent.</summary>
        public const string ManagerName = "GlobalManager";

        /// <summary>The longest user name or password the console's own input buffers hold.</summary>
        public const int MaxCredentialBytes = 0x103;

        /// <summary>The version field of the login request.</summary>
        public const uint LoginVersion = 0x18;

        /// <summary>The number of record lists of the architecture answer.</summary>
        public const int ArchitectureListCount = 9;

        /// <summary>The index of the shard list inside the architecture answer.</summary>
        public const int ArchitectureShardList = 5;

        /// <summary>The index of the program list in the architecture.</summary>
        public const int ArchitectureProgramList = 0;

        /// <summary>The index of the server process list in the architecture.</summary>
        public const int ArchitectureServerList = 7;

        /// <summary>Offset of the u16 online-user count inside a shard record.</summary>
        public const int ShardUsersOffset = 0x22d;

        private static readonly int[] RecordSizes = { 0x41, 0x41, 0x123, 0x122, 0x06, 0x22f, 0x47, 0x28, 0x11 };

        /// <summary>The record size of each architecture list.</summary>
        public static IReadOnlyList<int> ArchitectureRecordSizes => RecordSizes;

        /// <summary>The keep-alive: opcode 0x2002, empty body.</summary>
        public static Packet BuildKeepAlive() => new Packet { Opcode = OpKeepAlive };

        /// <summary>The console ident: [u16 len]"ServiceManager"[u8 0].</summary>
        public static Packet BuildIdentRequest()
        {
            byte[] name = Encoding.ASCII.GetBytes(ConsoleName);
            return new Packet { Opcode = OpIdent, Body = new BodyWriter().String(name).U8(0).ToArray() };
        }

        /// <summary>
        /// Reads the name of a peer's ident: [u16 len][name] and whatever follows. False for another opcode or a body
        /// shorter than its length.
        /// </summary>
        public static bool TryParseIdentName(Packet packet, [NotNullWhen(true)] out string? name)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            name = null;
            if (packet.Opcode != OpIdent)
            {
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryString(out byte[] raw))
            {
                return false;
            }
            name = Encoding.UTF8.GetString(raw);
            return true;
        }

        /// <summary>
        /// The login request: [u16 len]user, [u16 len]MD5 hex of the password, [u16 len]MD5 hex of the empty text, u32 0x18.
        /// Text outside ASCII needs <paramref name="encoding"/>: the hash is made of the bytes, so it must be the code page the
        /// account was created with. Returns an empty packet when the user or the password is longer than
        /// <see cref="MaxCredentialBytes"/> bytes. The password itself never leaves this call.
        /// </summary>
        public static Packet BuildLoginRequest(string user, string password, Encoding? encoding = null)
        {
            if (user == null)
            {
                throw new ArgumentNullException(nameof(user));
            }
            if (password == null)
            {
                throw new ArgumentNullException(nameof(password));
            }
            byte[] userBytes = WireText.Encode(user, encoding, nameof(user));
            byte[] passwordBytes = WireText.Encode(password, encoding, nameof(password));
            if (userBytes.Length > MaxCredentialBytes || passwordBytes.Length > MaxCredentialBytes)
            {
                return new Packet();
            }
            BodyWriter body = new BodyWriter();
            body.String(userBytes);
            body.String(Encoding.ASCII.GetBytes(Md5.Hex(passwordBytes)));
            body.String(Encoding.ASCII.GetBytes(Md5.Hex(new byte[0])));
            body.U32(LoginVersion);
            return new Packet { Opcode = OpLogin, Body = body.ToArray() };
        }

        /// <summary>
        /// Maps the login answer (0xB001) to its meaning: a first byte of 1 is a success, otherwise the refusal.
        /// A packet that is not 0xB001 is <see cref="LoginError.Transport"/>.
        /// </summary>
        public static LoginError ParseLoginResult(Packet packet)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            if (packet.Opcode != OpLoginResult)
            {
                return LoginError.Transport;
            }
            byte[] body = packet.Body;
            if (body.Length > 0 && body[0] == 0x01)
            {
                return LoginError.None;
            }
            if (body.Length == 1)
            {
                return LoginError.Version;      // {02}: no version field
            }
            if (body.Length >= 2)
            {
                switch (body[1])
                {
                    case 0x01:
                        return LoginError.Version;
                    case 0x03:
                        return LoginError.DbError;
                    case 0x04:
                        return LoginError.AccessDenied;
                    default:
                        return LoginError.BadCredentials;
                }
            }
            return LoginError.BadCredentials;
        }

        /// <summary>The architecture request: opcode 0x7002, empty body.</summary>
        public static Packet BuildArchitectureRequest() => new Packet { Opcode = OpArchitectureRequest };

        /// <summary>The concurrent-user request: opcode 0x7204, empty body.</summary>
        public static Packet BuildUserPollRequest() => new Packet { Opcode = OpUserPollRequest };

        /// <summary>
        /// Reads the architecture answer: nine lists, each <c>{ [u8 01][record] }* [u8 00]</c>, and nothing after the ninth
        /// terminator.
        /// </summary>
        public static bool TryParseArchitecture(Packet packet, [NotNullWhen(true)] out Architecture? architecture, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            architecture = null;
            if (packet.Opcode != OpArchitecture)
            {
                error = "not a 0xB002 frame";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            List<IReadOnlyList<byte[]>> lists = new List<IReadOnlyList<byte[]>>();
            List<ShardEntry> shards = new List<ShardEntry>();
            for (int list = 0; list < ArchitectureListCount; list++)
            {
                List<byte[]> records = new List<byte[]>();
                while (true)
                {
                    if (!reader.TryU8(out byte more))
                    {
                        error = "truncated: list " + list + " has no terminator";
                        return false;
                    }
                    if (more == 0)
                    {
                        break;
                    }
                    if (more != 1)
                    {
                        error = "list " + list + ": continuation byte is neither 00 nor 01";
                        return false;
                    }
                    if (!reader.TryBytes(RecordSizes[list], out byte[] record))
                    {
                        error = "truncated: list " + list + " record";
                        return false;
                    }
                    records.Add(record);
                    if (list == ArchitectureShardList)
                    {
                        shards.Add(new ShardEntry(
                            (ushort)(record[0] | (record[1] << 8)),
                            (ushort)(record[ShardUsersOffset] | (record[ShardUsersOffset + 1] << 8)),
                            record));
                    }
                }
                lists.Add(records);
            }
            if (reader.Remaining != 0)
            {
                error = "bytes left after the ninth list";
                return false;
            }
            architecture = new Architecture(lists, shards);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the concurrent-user answer: [u8 b0][u32 total][u32 second][u32 third][u8 n] and n times
        /// ([u16 shard id][u16 users]). The body must hold exactly the announced entries.
        /// </summary>
        public static bool TryParseUserPoll(Packet packet, [NotNullWhen(true)] out UserPoll? poll, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            poll = null;
            if (packet.Opcode != OpUserPoll)
            {
                error = "not a 0xB204 frame";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte b0) || !reader.TryU32(out uint total) || !reader.TryU32(out uint second) ||
                !reader.TryU32(out uint third) || !reader.TryU8(out byte count))
            {
                error = "truncated: the fixed part is 14 bytes";
                return false;
            }
            if (reader.Remaining != count * 4)
            {
                error = "the body does not hold exactly the announced shard entries";
                return false;
            }
            List<UserPollShard> shards = new List<UserPollShard>();
            for (int i = 0; i < count; i++)
            {
                reader.TryU16(out ushort id);
                reader.TryU16(out ushort users);
                shards.Add(new UserPollShard(id, users));
            }
            poll = new UserPoll(b0, total, second, third, shards);
            error = null;
            return true;
        }

        /// <summary>
        /// The 0x600D frames of a multi-part ("massive") message: an announce <c>[01][u16 parts][u16 inner opcode]</c>, then one
        /// frame <c>[00][up to 4090 bytes]</c> per part. An empty body gives the announce alone; more than 65535 parts give no
        /// frames at all.
        /// </summary>
        public static IReadOnlyList<Packet> BuildMassiveFrames(Packet inner)
        {
            if (inner == null)
            {
                throw new ArgumentNullException(nameof(inner));
            }
            List<Packet> frames = new List<Packet>();
            int size = inner.Body.Length;
            int parts = (size + MassivePartBytes - 1) / MassivePartBytes;
            if (parts > 0xffff)
            {
                return frames;
            }
            frames.Add(new Packet
            {
                Opcode = Multipart.Opcode,
                Body = new BodyWriter().U8(1).U16((ushort)parts).U16(inner.Opcode).ToArray()
            });
            for (int start = 0; start < size; start += MassivePartBytes)
            {
                BodyWriter part = new BodyWriter().U8(0);
                part.Bytes(new ReadOnlySpan<byte>(inner.Body, start, Math.Min(MassivePartBytes, size - start)));
                frames.Add(new Packet { Opcode = Multipart.Opcode, Body = part.ToArray() });
            }
            return frames;
        }
    }
}
