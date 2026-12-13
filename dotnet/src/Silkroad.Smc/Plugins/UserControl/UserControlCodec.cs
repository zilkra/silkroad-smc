using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using Silkroad.Net;

namespace Silkroad.Smc.Plugins.UserControl
{
    /// <summary>
    /// The UserControl plugin of the console: a list of the logged-in users and one ban action, as a pure codec.
    /// The shared vectors in <c>vectors/&lt;game build&gt;/usercontrol.txt</c> pin every message. A builder that refuses its
    /// input returns an empty packet (opcode 0, nothing to send).
    /// </summary>
    public static class UserControlCodec
    {
        /// <summary>User query request.</summary>
        public const ushort OpUserQuery = 0x7200;

        /// <summary>Ban request.</summary>
        public const ushort OpBan = 0x7201;

        /// <summary>User list answer.</summary>
        public const ushort OpUserList = 0xb200;

        /// <summary>Ban answer.</summary>
        public const ushort OpBanResult = 0xb201;

        /// <summary>A message the console consumes and ignores.</summary>
        public const ushort OpIgnored = 0xb41d;

        /// <summary>The longest request text, in bytes.</summary>
        public const int MaxRequestText = 0x80;

        /// <summary>The first byte of a 0xB200 answer that holds a page of rows.</summary>
        public const byte PageFollows = 1;

        /// <summary>The first byte of a 0xB201 answer that reports a failure; the reason byte follows.</summary>
        public const byte BanFailed = 2;

        /// <summary>Ban failure reason: the user was not found.</summary>
        public const byte BanReasonNoUser = 1;

        /// <summary>Ban failure reason: the relay to the module failed.</summary>
        public const byte BanReasonRelay = 2;

        private const int IpWidth = 0x10;

        /// <summary>
        /// The user query: [u16 len][text], 1 to 128 bytes. The text "*" asks for every user, otherwise the text is a
        /// wildcard on the user name. Text outside ASCII needs <c>encoding</c>.
        /// </summary>
        public static Packet BuildUserQuery(string text, Encoding? encoding = null) => BuildTextRequest(OpUserQuery, text, encoding);

        /// <summary>The user query with the text as raw bytes.</summary>
        public static Packet BuildUserQuery(ReadOnlySpan<byte> text) => BuildTextRequest(OpUserQuery, text);

        /// <summary>The ban request: [u16 len][account name], 1 to 128 bytes. Text outside ASCII needs <c>encoding</c>.</summary>
        public static Packet BuildBan(string name, Encoding? encoding = null) => BuildTextRequest(OpBan, name, encoding);

        /// <summary>The ban request with the name as raw bytes.</summary>
        public static Packet BuildBan(ReadOnlySpan<byte> name) => BuildTextRequest(OpBan, name);

        private static Packet BuildTextRequest(ushort opcode, string text, Encoding? encoding)
        {
            if (text == null)
            {
                throw new ArgumentNullException(nameof(text));
            }
            return BuildTextRequest(opcode, WireText.Encode(text, encoding, nameof(text)));
        }

        private static Packet BuildTextRequest(ushort opcode, ReadOnlySpan<byte> text)
        {
            if (text.Length == 0 || text.Length > MaxRequestText)
            {
                return new Packet();
            }
            return new Packet { Opcode = opcode, Body = new BodyWriter().String(text).ToArray() };
        }

        /// <summary>
        /// Reads the user list answer. The first byte is the result; a result other than 1 is followed by one more byte
        /// and no rows. For 1 the rest is <c>[u8 more] { row [u8 more] }</c> until a zero flag; a row is client ip u32, jid u32,
        /// grade u8, [u16 len]user id, content u8, shard u16 and a 16 byte login time (SYSTEMTIME). Bytes after the final zero flag are ignored.
        /// </summary>
        public static bool TryParseUserList(Packet packet, [NotNullWhen(true)] out UserListResult? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpUserList)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte first))
            {
                error = "truncated: missing the result byte";
                return false;
            }
            if (first != PageFollows)
            {
                if (!reader.TryU8(out byte extra))
                {
                    error = "truncated: missing the byte after a non-page result";
                    return false;
                }
                result = new UserListResult(first, extra, new List<UserRow>());
                error = null;
                return true;
            }
            if (!reader.TryU8(out byte more))
            {
                error = "truncated: missing the row continuation byte";
                return false;
            }
            List<UserRow> rows = new List<UserRow>();
            while (more != 0)
            {
                if (!reader.TryU32(out uint clientIp) || !reader.TryU32(out uint jid) || !reader.TryU8(out byte grade) ||
                    !reader.TryString(out byte[] userId) || !reader.TryU8(out byte contentId) || !reader.TryU16(out ushort shardId) ||
                    !reader.TryBytes(IpWidth, out byte[] loginTime))
                {
                    error = reader.Error ?? "truncated: incomplete user row";
                    return false;
                }
                rows.Add(new UserRow(clientIp, jid, grade, userId, contentId, shardId, loginTime));
                if (!reader.TryU8(out more))
                {
                    error = "truncated: missing the row continuation byte";
                    return false;
                }
            }
            result = new UserListResult(first, 0, rows);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the ban answer: [u8 result] and, when the result is 2, [u8 reason]. Every other result is the success
        /// text. Trailing bytes are ignored.
        /// </summary>
        public static bool TryParseBanResult(Packet packet, [NotNullWhen(true)] out BanResult? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpBanResult)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte first))
            {
                error = "truncated: missing the result byte";
                return false;
            }
            byte reason = 0;
            if (first == BanFailed && !reader.TryU8(out reason))
            {
                error = "truncated: missing the reason byte";
                return false;
            }
            result = new BanResult(first, reason);
            error = null;
            return true;
        }

        /// <summary>The console's text for a ban failure reason; an empty string for any reason it does not name.</summary>
        public static string BanReasonText(byte reason)
        {
            switch (reason)
            {
                case BanReasonNoUser:
                    return "cannot find user";
                case BanReasonRelay:
                    return "relay failed";
                default:
                    return "";
            }
        }
    }
}
