using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using Silkroad.Net;

namespace Silkroad.Smc.Plugins.ServerControl
{
    /// <summary>
    /// The ServerControl plugin of the console: the machine/shard overview (the faculty and performance polls, launch,
    /// shutdown, shard data and the suspect-user list), as a pure codec. The shared vectors in
    /// <c>vectors/&lt;game build&gt;/server_control.txt</c> pin every message. A builder that refuses its input returns an
    /// empty packet (opcode 0, nothing to send).
    /// <para>
    /// Only the wire codec is ported. The console's cached module state, its command watchdogs and its local
    /// operator-command checks stay in the application that drives this codec.
    /// </para>
    /// </summary>
    public static class ServerControlCodec
    {
        /// <summary>The faculty poll request.</summary>
        public const ushort OpFacultyPoll = 0x7005;

        /// <summary>The launch request.</summary>
        public const ushort OpLaunch = 0x7006;

        /// <summary>The shutdown request.</summary>
        public const ushort OpShutdown = 0x7007;

        /// <summary>The service start/stop request.</summary>
        public const ushort OpServiceStartStop = 0x7008;

        /// <summary>The performance poll request.</summary>
        public const ushort OpPerfPoll = 0x7009;

        /// <summary>The shard data request (rename or maximum user count).</summary>
        public const ushort OpShardData = 0x7010;

        /// <summary>The service type request.</summary>
        public const ushort OpServiceType = 0x7011;

        /// <summary>The shard service list request.</summary>
        public const ushort OpShardServiceList = 0x7012;

        /// <summary>The article refresh request.</summary>
        public const ushort OpRefreshArticle = 0x7202;

        /// <summary>The franchise IP refresh request.</summary>
        public const ushort OpRefreshFranchise = 0x7205;

        /// <summary>The forced shutdown request.</summary>
        public const ushort OpForcedShutdown = 0x7308;

        /// <summary>The suspect-user request (sent through the shard relay).</summary>
        public const ushort OpSuspectUser = 0x4014;

        /// <summary>The topology push.</summary>
        public const ushort OpTopologyPush = 0x2005;

        /// <summary>The faculty poll answer.</summary>
        public const ushort OpFacultyAnswer = 0xb005;

        /// <summary>The launch answer.</summary>
        public const ushort OpLaunchAnswer = 0xb006;

        /// <summary>The shutdown answer.</summary>
        public const ushort OpShutdownAnswer = 0xb007;

        /// <summary>The service start/stop answer.</summary>
        public const ushort OpServiceAnswer = 0xb008;

        /// <summary>The performance poll answer.</summary>
        public const ushort OpPerfAnswer = 0xb009;

        /// <summary>The shard data answer.</summary>
        public const ushort OpShardDataAnswer = 0xb010;

        /// <summary>The service type answer.</summary>
        public const ushort OpServiceTypeAnswer = 0xb011;

        /// <summary>The shard service list answer.</summary>
        public const ushort OpShardServiceListAnswer = 0xb012;

        /// <summary>The article refresh answer.</summary>
        public const ushort OpArticleAnswer = 0xb202;

        /// <summary>The franchise refresh answer.</summary>
        public const ushort OpFranchiseAnswer = 0xb205;

        /// <summary>The forced shutdown answer.</summary>
        public const ushort OpForcedShutdownAnswer = 0xb308;

        /// <summary>The suspect-user answer.</summary>
        public const ushort OpSuspectUserAnswer = 0x8014;

        /// <summary>The result byte that means failure in the shard data, shard service list and franchise answers.</summary>
        public const byte ResultFailure = 2;

        /// <summary>The result byte that means success in the franchise answer.</summary>
        public const byte ResultSuccess = 1;

        /// <summary>The 0x7008 operation byte that starts a service.</summary>
        public const byte ServiceStart = 1;

        /// <summary>The 0x7008 operation byte that stops a service.</summary>
        public const byte ServiceStop = 2;

        /// <summary>The 0x7010 mode byte of a rename.</summary>
        public const byte ShardModeName = 0;

        /// <summary>The 0x7010 mode byte of a maximum user count change.</summary>
        public const byte ShardModeMaxUser = 1;

        /// <summary>The 0x7011 service type that means operating.</summary>
        public const byte TypeOperating = 0;

        /// <summary>The 0x7011 service type that means examine (maintenance). ServerControl.dll sends the literal 1 for it.</summary>
        public const byte TypeExamine = 1;

        /// <summary>The 0x7011 service type that means hidden. ServerControl.dll sends the literal 2 for it.</summary>
        public const byte TypeHidden = 2;

        /// <summary>
        /// The 0x4014 command that registers users. The console's answer handler names 0, 1 and 2 "Register",
        /// "Unregister" and "Show Registered" (ServerControl.dll FUN_100124d0), and the ShardManager runs its register
        /// branch for 0 and 1.
        /// </summary>
        public const uint SuspectRegister = 0;

        /// <summary>The 0x4014 command that unregisters users; see <see cref="SuspectRegister"/>.</summary>
        public const uint SuspectUnregister = 1;

        /// <summary>The 0x4014 command that asks for the registered list; no list follows.</summary>
        public const uint SuspectShow = 2;

        /// <summary>
        /// The largest body one plain frame carries. A longer suspect-user list is refused instead of cut. The console's
        /// own allocation size is not visible in the export, so the value is not confirmed against a server.
        /// </summary>
        public const int MaxFrameBody = 4090;

        /// <summary>The longest shard name, in bytes ("max shard name is 16 byte").</summary>
        public const int MaxShardNameBytes = 16;

        /// <summary>The faculty poll: <c>[u16 node id]</c>.</summary>
        public static Packet BuildFacultyPoll(ushort nodeId) =>
            new Packet { Opcode = OpFacultyPoll, Body = new BodyWriter().U16(nodeId).ToArray() };

        /// <summary>The performance poll: <c>[u16 machine node id]</c>.</summary>
        public static Packet BuildPerfPoll(ushort machineNodeId) =>
            new Packet { Opcode = OpPerfPoll, Body = new BodyWriter().U16(machineNodeId).ToArray() };

        /// <summary>The shard service list request: an empty body.</summary>
        public static Packet BuildShardServiceListRequest() => new Packet { Opcode = OpShardServiceList };

        /// <summary>The launch request: <c>[u16 node id]</c>.</summary>
        public static Packet BuildLaunchRequest(ushort nodeId) =>
            new Packet { Opcode = OpLaunch, Body = new BodyWriter().U16(nodeId).ToArray() };

        /// <summary>
        /// The shutdown request: <c>[u16 node id]</c>, with opcode 0x7007 normally and 0x7308 when
        /// <paramref name="forced"/> is true.
        /// </summary>
        public static Packet BuildShutdownRequest(ushort nodeId, bool forced) =>
            new Packet { Opcode = forced ? OpForcedShutdown : OpShutdown, Body = new BodyWriter().U16(nodeId).ToArray() };

        /// <summary>The service type change: <c>[u16 shard id][u8 service type]</c>.</summary>
        public static Packet BuildServiceTypeChange(ushort shardId, byte serviceType) =>
            new Packet { Opcode = OpServiceType, Body = new BodyWriter().U16(shardId).U8(serviceType).ToArray() };

        /// <summary>
        /// The shard rename: <c>[u16 shard id][u8 0][u16 len]name</c>. A name over 16 bytes is refused.
        /// Text outside ASCII needs <paramref name="encoding"/>.
        /// </summary>
        public static Packet BuildShardNameChange(ushort shardId, string name, Encoding? encoding = null)
        {
            if (name == null)
            {
                throw new ArgumentNullException(nameof(name));
            }
            return BuildShardNameChange(shardId, WireText.Encode(name, encoding, nameof(name)));
        }

        /// <summary>The shard rename with the name as raw bytes.</summary>
        public static Packet BuildShardNameChange(ushort shardId, ReadOnlySpan<byte> name)
        {
            if (name.Length > MaxShardNameBytes)
            {
                return new Packet();
            }
            BodyWriter writer = new BodyWriter().U16(shardId).U8(ShardModeName).String(name);
            return new Packet { Opcode = OpShardData, Body = writer.ToArray() };
        }

        /// <summary>
        /// The maximum user count change: <c>[u16 shard id][u8 1][u16 max user]</c>. The width of the value is not
        /// confirmed against a server; a u16 follows the answer's field and the server's reader.
        /// </summary>
        public static Packet BuildShardMaxUser(ushort shardId, ushort maxUser) =>
            new Packet { Opcode = OpShardData, Body = new BodyWriter().U16(shardId).U8(ShardModeMaxUser).U16(maxUser).ToArray() };

        /// <summary>The service start/stop: <c>[u8 operation][u16 node id]</c>; 1 starts and 2 stops.</summary>
        public static Packet BuildServiceStartStop(bool start, ushort nodeId) =>
            new Packet
            {
                Opcode = OpServiceStartStop,
                Body = new BodyWriter().U8(start ? ServiceStart : ServiceStop).U16(nodeId).ToArray()
            };

        /// <summary>The article refresh: an empty body.</summary>
        public static Packet BuildRefreshArticle() => new Packet { Opcode = OpRefreshArticle };

        /// <summary>The franchise IP refresh: an empty body.</summary>
        public static Packet BuildRefreshFranchiseIp() => new Packet { Opcode = OpRefreshFranchise };

        /// <summary>
        /// The suspect-user request: <c>[u32 command]</c> and, unless the command is
        /// <see cref="SuspectShow"/>, <c>[u32 count]</c> and one u32 jid per element. A register or unregister list
        /// that cannot fit one frame is refused, not cut. The caller adds the shard relay envelope.
        /// </summary>
        public static Packet BuildSuspectUserRequest(uint command, IReadOnlyList<uint> jids)
        {
            if (jids == null)
            {
                throw new ArgumentNullException(nameof(jids));
            }
            BodyWriter writer = new BodyWriter().U32(command);
            if (command != SuspectShow)
            {
                if (jids.Count > (MaxFrameBody - 8) / 4)
                {
                    return new Packet();
                }
                writer.U32((uint)jids.Count);
                for (int i = 0; i < jids.Count; i++)
                {
                    writer.U32(jids[i]);
                }
            }
            return new Packet { Opcode = OpSuspectUser, Body = writer.ToArray() };
        }

        /// <summary>Reads the topology push; the body is kept verbatim and any length is accepted.</summary>
        public static bool TryParseTopologyPush(Packet packet, [NotNullWhen(true)] out RawAnswer? result, [NotNullWhen(false)] out string? error) =>
            TryParseRaw(packet, OpTopologyPush, out result, out error);

        /// <summary>Reads the faculty poll answer; the body is kept verbatim and any length is accepted.</summary>
        public static bool TryParseFacultyAnswer(Packet packet, [NotNullWhen(true)] out RawAnswer? result, [NotNullWhen(false)] out string? error) =>
            TryParseRaw(packet, OpFacultyAnswer, out result, out error);

        /// <summary>Reads the launch answer; the body is kept verbatim and any length is accepted.</summary>
        public static bool TryParseLaunchAnswer(Packet packet, [NotNullWhen(true)] out RawAnswer? result, [NotNullWhen(false)] out string? error) =>
            TryParseRaw(packet, OpLaunchAnswer, out result, out error);

        /// <summary>Reads the shutdown answer; the body is kept verbatim and any length is accepted.</summary>
        public static bool TryParseShutdownAnswer(Packet packet, [NotNullWhen(true)] out RawAnswer? result, [NotNullWhen(false)] out string? error) =>
            TryParseRaw(packet, OpShutdownAnswer, out result, out error);

        /// <summary>Reads the performance poll answer; the body is kept verbatim and any length is accepted.</summary>
        public static bool TryParsePerfAnswer(Packet packet, [NotNullWhen(true)] out RawAnswer? result, [NotNullWhen(false)] out string? error) =>
            TryParseRaw(packet, OpPerfAnswer, out result, out error);

        /// <summary>Reads the service type answer; the body is kept verbatim and any length is accepted.</summary>
        public static bool TryParseServiceTypeAnswer(Packet packet, [NotNullWhen(true)] out RawAnswer? result, [NotNullWhen(false)] out string? error) =>
            TryParseRaw(packet, OpServiceTypeAnswer, out result, out error);

        /// <summary>
        /// Reads the article refresh answer 0xB202: <c>[u16 node id][u8 result]</c> (ServerControl.dll 0x10011e30).
        /// Result 1 is "article refreshed"; anything else is a failure. Trailing bytes are ignored.
        /// </summary>
        public static bool TryParseArticleAnswer(Packet packet, [NotNullWhen(true)] out ArticleAnswer? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpArticleAnswer)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU16(out ushort nodeId) || !reader.TryU8(out byte status))
            {
                error = "truncated: 0xB202 needs u16,u8";
                return false;
            }
            result = new ArticleAnswer(nodeId, status);
            error = null;
            return true;
        }

        /// <summary>Reads the forced shutdown answer; the body is kept verbatim and any length is accepted.</summary>
        public static bool TryParseForcedShutdownAnswer(Packet packet, [NotNullWhen(true)] out RawAnswer? result, [NotNullWhen(false)] out string? error) =>
            TryParseRaw(packet, OpForcedShutdownAnswer, out result, out error);

        /// <summary>
        /// Reads the 0xB008 service answer: <c>[u8 result][u8 reason][u8 operation][u16 node id]</c>. Trailing bytes are
        /// ignored. The first byte is the result (1 = success); on a failure the second indexes the console's reason
        /// table; the third is the operation (1 start, 2 stop) (ServerControl.dll FUN_10011a80).
        /// </summary>
        public static bool TryParseServiceAnswer(Packet packet, [NotNullWhen(true)] out ServiceAnswer? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpServiceAnswer)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte first) || !reader.TryU8(out byte second) || !reader.TryU8(out byte third) ||
                !reader.TryU16(out ushort nodeId))
            {
                error = "truncated: 0xB008 needs u8,u8,u8,u16";
                return false;
            }
            result = new ServiceAnswer(first, second, third, nodeId);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the 0xB010 shard data answer: <c>[u8 result]</c>; when the result is 2 nothing else is read.
        /// Otherwise <c>[u16 shard id][u8 mode]</c> and, for mode 0, a <c>[u16 len]</c> name, else a u16 maximum user
        /// count. A missing or short value leaves <see cref="ShardDataAnswer.HasValue"/> false instead of failing, and
        /// an over-long name length is clamped to the bytes left. Trailing bytes are ignored.
        /// </summary>
        public static bool TryParseShardDataAnswer(Packet packet, [NotNullWhen(true)] out ShardDataAnswer? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpShardDataAnswer)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte status))
            {
                error = "truncated: missing the result byte";
                return false;
            }
            if (status == ResultFailure)
            {
                result = new ShardDataAnswer(status, 0, 0, false, Array.Empty<byte>(), 0);
                error = null;
                return true;
            }
            if (!reader.TryU16(out ushort shardId) || !reader.TryU8(out byte mode))
            {
                error = "truncated: missing the shard id / mode";
                return false;
            }
            bool hasValue;
            byte[] name = Array.Empty<byte>();
            ushort maxUser = 0;
            if (mode == ShardModeName)
            {
                hasValue = TryClampedString(reader, out name);
            }
            else
            {
                hasValue = reader.TryU16(out maxUser);
            }
            result = new ShardDataAnswer(status, shardId, mode, hasValue, name, maxUser);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the 0xB012 shard service list: <c>[u8 result]</c>; 2 ends the body. Otherwise <c>[u8 more]</c> and,
        /// while it is non-zero, <c>[u16 shard id][u8 service type][u8 more]</c>. The entry's last byte is the loop
        /// flag. Bytes after the closing zero are ignored.
        /// </summary>
        public static bool TryParseShardServiceList(Packet packet, [NotNullWhen(true)] out ShardServiceList? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpShardServiceListAnswer)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte status))
            {
                error = "truncated: missing the result byte";
                return false;
            }
            List<ShardServiceEntry> entries = new List<ShardServiceEntry>();
            if (status == ResultFailure)
            {
                result = new ShardServiceList(status, entries);
                error = null;
                return true;
            }
            if (!reader.TryU8(out byte more))
            {
                error = "truncated: missing the list continuation byte";
                return false;
            }
            while (more != 0)
            {
                if (!reader.TryU16(out ushort shardId) || !reader.TryU8(out byte serviceType) || !reader.TryU8(out more))
                {
                    error = "truncated: incomplete shard entry";
                    return false;
                }
                entries.Add(new ShardServiceEntry(shardId, serviceType));
            }
            result = new ShardServiceList(status, entries);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the 0xB205 franchise answer: <c>[u8 result]</c> and, when the result is 1, <c>[u32 count]</c>. Any
        /// other result reads nothing more. What the count counts is not confirmed against a server. Trailing bytes
        /// are ignored.
        /// </summary>
        public static bool TryParseFranchiseAnswer(Packet packet, [NotNullWhen(true)] out FranchiseAnswer? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpFranchiseAnswer)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte status))
            {
                error = "truncated: missing the result byte";
                return false;
            }
            uint count = 0;
            if (status == ResultSuccess && !reader.TryU32(out count))
            {
                error = "truncated: missing the u32 count";
                return false;
            }
            result = new FranchiseAnswer(status, count);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the 0x8014 suspect-user answer: <c>[u32 result][u16 shard id][u32 command][u32 count]</c> and, unless the
        /// result is 2 (failed; 1 is done), <c>count</c> u32 jids. The command is the echo of the request (0 register,
        /// 1 unregister, 2 show). A short list keeps the whole jids that fit and is marked
        /// <see cref="SuspectUserAnswer.Truncated"/> instead of failing. Trailing bytes are ignored
        /// (ServerControl.dll FUN_100124d0).
        /// </summary>
        public static bool TryParseSuspectUserAnswer(Packet packet, [NotNullWhen(true)] out SuspectUserAnswer? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpSuspectUserAnswer)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU32(out uint first) || !reader.TryU16(out ushort shardId) || !reader.TryU32(out uint command) ||
                !reader.TryU32(out uint count))
            {
                error = "truncated: 0x8014 needs u32,u16,u32,u32";
                return false;
            }
            List<uint> jids = new List<uint>();
            bool truncated = false;
            if (first != ResultFailure)
            {
                for (uint i = 0; i < count; i++)
                {
                    if (!reader.TryU32(out uint jid))
                    {
                        truncated = true;
                        break;
                    }
                    jids.Add(jid);
                }
            }
            result = new SuspectUserAnswer(first, shardId, command, count, jids, truncated);
            error = null;
            return true;
        }

        private static bool TryParseRaw(Packet packet, ushort opcode, [NotNullWhen(true)] out RawAnswer? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != opcode)
            {
                error = "wrong opcode";
                return false;
            }
            result = new RawAnswer(packet.Body);
            error = null;
            return true;
        }

        /// <summary>Reads the console's clamped string: a u16 length, then that many bytes or all that are left.</summary>
        private static bool TryClampedString(BodyReader reader, out byte[] value)
        {
            if (!reader.TryU16(out ushort length))
            {
                value = Array.Empty<byte>();
                return false;
            }
            return reader.TryBytes(Math.Min(length, reader.Remaining), out value);
        }
    }
}
