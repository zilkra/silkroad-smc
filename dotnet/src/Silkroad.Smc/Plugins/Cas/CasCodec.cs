using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using Silkroad.Net;

namespace Silkroad.Smc.Plugins.Cas
{
    /// <summary>
    /// The CAS plugin of the console (the customer assistance service), as a pure codec: the character lookups, the
    /// chat sessions, the chat log, the searches, the item actions, the statistics and the list request, plus their
    /// answers. The shared vectors in <c>vectors/&lt;game build&gt;/cas.txt</c> pin every message.
    /// <para>
    /// A builder returns an empty packet (opcode 0, nothing to send) when a string does not fit its u16 length prefix.
    /// The lookups, searches and the chat log are inner messages whose text the server uses in a database command, so
    /// a caller that sends text from another person must refuse a <c>'</c> in it.
    /// </para>
    /// </summary>
    public static class CasCodec
    {
        /// <summary>The inner opcode of the character lookup request.</summary>
        public const ushort OpCharLookup = 0x4009;

        /// <summary>The inner opcode of the flagged character lookup request.</summary>
        public const ushort OpCharLookupFlagged = 0x400a;

        /// <summary>The list request.</summary>
        public const ushort OpListRequest = 0x7413;

        /// <summary>The statistics request.</summary>
        public const ushort OpStatistics = 0x741a;

        /// <summary>The item action request.</summary>
        public const ushort OpItemAction = 0x3414;

        /// <summary>The chat session request.</summary>
        public const ushort OpChatSession = 0x7416;

        /// <summary>The chat log request.</summary>
        public const ushort OpChatLog = 0x7418;

        /// <summary>The search request.</summary>
        public const ushort OpSearch = 0x7419;

        /// <summary>The free-text search request.</summary>
        public const ushort OpSearchQuery = 0x741b;

        /// <summary>The character lookup answer.</summary>
        public const ushort OpCharLookupResult = 0x8009;

        /// <summary>The flagged character lookup answer.</summary>
        public const ushort OpCharLookupFlaggedResult = 0x800a;

        /// <summary>The item event push.</summary>
        public const ushort OpItemEvent = 0x3415;

        /// <summary>The item list answer.</summary>
        public const ushort OpItemList = 0x3417;

        /// <summary>The relay failure answer.</summary>
        public const ushort OpRelayError = 0xb203;

        /// <summary>The list answer.</summary>
        public const ushort OpListResult = 0xb413;

        /// <summary>The chat session answer.</summary>
        public const ushort OpChatSessionResult = 0xb416;

        /// <summary>The chat log answer.</summary>
        public const ushort OpChatLogResult = 0xb418;

        /// <summary>The search answer.</summary>
        public const ushort OpSearchResult = 0xb419;

        /// <summary>The statistics answer.</summary>
        public const ushort OpStatisticsResult = 0xb41a;

        /// <summary>The free-text search answer.</summary>
        public const ushort OpQuerySearchResult = 0xb41b;

        /// <summary>The longest user account the console's edit accepts, in characters.</summary>
        public const int MaxAccountChars = 127;

        /// <summary>The longest character name the console's edit accepts, in characters.</summary>
        public const int MaxNameChars = 15;

        /// <summary>The longest chat line the console's edit accepts, in bytes.</summary>
        public const int MaxChatChars = 100;

        /// <summary>The tail string count of the three-string item action shape.</summary>
        public const int ItemThreeStringShape = 3;

        /// <summary>The tail string count of the two-string item action shape.</summary>
        public const int ItemTwoStringShape = 2;

        private const int MaxStringBytes = 0xffff;

        /// <summary>
        /// The character lookup: <c>[u16 len]name</c>. The server puts the name into a database command, so a caller
        /// that sends a name from another person must refuse a <c>'</c> in it. Text outside ASCII needs
        /// <paramref name="encoding"/>.
        /// </summary>
        public static Packet BuildCharLookup(string name, Encoding? encoding = null)
        {
            if (name == null)
            {
                throw new ArgumentNullException(nameof(name));
            }
            return BuildCharLookup(WireText.Encode(name, encoding, nameof(name)));
        }

        /// <summary>The character lookup with the name as raw bytes.</summary>
        public static Packet BuildCharLookup(ReadOnlySpan<byte> name)
        {
            BodyWriter writer = new BodyWriter();
            if (!TryString(writer, name))
            {
                return new Packet();
            }
            return new Packet { Opcode = OpCharLookup, Body = writer.ToArray() };
        }

        /// <summary>
        /// The flagged character lookup: <c>[u8 flag][u16 len]name</c>. The meaning of the flag is not confirmed
        /// against a server. The server puts the name into a database command, so a caller that sends a name from
        /// another person must refuse a <c>'</c> in it. Text outside ASCII needs <paramref name="encoding"/>.
        /// </summary>
        public static Packet BuildCharLookupFlagged(byte flag, string name, Encoding? encoding = null)
        {
            if (name == null)
            {
                throw new ArgumentNullException(nameof(name));
            }
            return BuildCharLookupFlagged(flag, WireText.Encode(name, encoding, nameof(name)));
        }

        /// <summary>The flagged character lookup with the name as raw bytes.</summary>
        public static Packet BuildCharLookupFlagged(byte flag, ReadOnlySpan<byte> name)
        {
            BodyWriter writer = new BodyWriter().U8(flag);
            if (!TryString(writer, name))
            {
                return new Packet();
            }
            return new Packet { Opcode = OpCharLookupFlagged, Body = writer.ToArray() };
        }

        /// <summary>
        /// The chat session operation: <c>[u8 op][u32 arg]</c> and, for op 2 only, <c>[u16 len]text</c>. Op 0 invites,
        /// 1 closes and 2 sends a chat line. The u32 argument's width is not confirmed against a server.
        /// </summary>
        public static Packet BuildChatSessionOp(ChatSessionOp op)
        {
            if (op == null)
            {
                throw new ArgumentNullException(nameof(op));
            }
            BodyWriter writer = new BodyWriter().U8(op.Op).U32(op.Arg);
            if (op.Op == 2 && !TryString(writer, op.Text))
            {
                return new Packet();
            }
            return new Packet { Opcode = OpChatSession, Body = writer.ToArray() };
        }

        /// <summary>
        /// The chat log request: <c>[u32 key][u16 field][u16 len]account[u16 len]char</c>. It is an inner message;
        /// retail sends it as 0x600D framing, so the caller sends it with <see cref="SmcSession.RequestMassiveAsync"/>.
        /// The server puts the account and character names into a database command, so a caller that sends them from
        /// another person must refuse a <c>'</c> in them. Text outside ASCII needs <paramref name="encoding"/>.
        /// </summary>
        public static Packet BuildChatLogRequest(uint key, ushort field, string account, string charName, Encoding? encoding = null)
        {
            if (account == null)
            {
                throw new ArgumentNullException(nameof(account));
            }
            if (charName == null)
            {
                throw new ArgumentNullException(nameof(charName));
            }
            return BuildChatLogRequest(
                key,
                field,
                WireText.Encode(account, encoding, nameof(account)),
                WireText.Encode(charName, encoding, nameof(charName)));
        }

        /// <summary>The chat log request with the account and character names as raw bytes.</summary>
        public static Packet BuildChatLogRequest(uint key, ushort field, ReadOnlySpan<byte> account, ReadOnlySpan<byte> charName)
        {
            BodyWriter writer = new BodyWriter().U32(key).U16(field);
            if (!TryString(writer, account) || !TryString(writer, charName))
            {
                return new Packet();
            }
            return new Packet { Opcode = OpChatLog, Body = writer.ToArray() };
        }

        /// <summary>
        /// The search request: five <c>[u16 len]</c> strings, with <c>[u8][u8][u32][u32]</c> between the second and the
        /// third. Which dialog field feeds which string slot, and the meaning of the two flags, are not confirmed
        /// against a server. The server puts the strings into a database command, so a caller that sends text from
        /// another person must refuse a <c>'</c> in it.
        /// </summary>
        public static Packet BuildSearch(SearchRequest request)
        {
            if (request == null)
            {
                throw new ArgumentNullException(nameof(request));
            }
            BodyWriter writer = new BodyWriter();
            if (!TryString(writer, request.Text1) || !TryString(writer, request.Text2))
            {
                return new Packet();
            }
            writer.U8(request.Flag1).U8(request.Flag2).U32(request.Value1).U32(request.Value2);
            if (!TryString(writer, request.Text3) || !TryString(writer, request.Text4) || !TryString(writer, request.Text5))
            {
                return new Packet();
            }
            return new Packet { Opcode = OpSearch, Body = writer.ToArray() };
        }

        /// <summary>
        /// The free-text search: <c>[u16 category][u8 flag][u16 len]str1, str2, query</c>. The meaning of the category
        /// and the flag is not confirmed against a server. The server puts the strings into a database command, so a
        /// caller that sends text from another person must refuse a <c>'</c> in it. Text outside ASCII needs
        /// <paramref name="encoding"/>.
        /// </summary>
        public static Packet BuildSearchQuery(ushort category, byte flag, string str1, string str2, string query, Encoding? encoding = null)
        {
            if (str1 == null)
            {
                throw new ArgumentNullException(nameof(str1));
            }
            if (str2 == null)
            {
                throw new ArgumentNullException(nameof(str2));
            }
            if (query == null)
            {
                throw new ArgumentNullException(nameof(query));
            }
            return BuildSearchQuery(
                category,
                flag,
                WireText.Encode(str1, encoding, nameof(str1)),
                WireText.Encode(str2, encoding, nameof(str2)),
                WireText.Encode(query, encoding, nameof(query)));
        }

        /// <summary>The free-text search with the three strings as raw bytes.</summary>
        public static Packet BuildSearchQuery(ushort category, byte flag, ReadOnlySpan<byte> str1, ReadOnlySpan<byte> str2, ReadOnlySpan<byte> query)
        {
            BodyWriter writer = new BodyWriter().U16(category).U8(flag);
            if (!TryString(writer, str1) || !TryString(writer, str2) || !TryString(writer, query))
            {
                return new Packet();
            }
            return new Packet { Opcode = OpSearchQuery, Body = writer.ToArray() };
        }

        /// <summary>
        /// The item action: <c>[u8 action][u32 cas index]</c>, then an optional <c>[u8 flag]</c> and the tail strings
        /// in wire order. The tail shape does not depend on the action byte, which is a free input, and which action
        /// value belongs to which shape is not confirmed against a server.
        /// </summary>
        public static Packet BuildItemAction(ItemAction action)
        {
            if (action == null)
            {
                throw new ArgumentNullException(nameof(action));
            }
            BodyWriter writer = new BodyWriter().U8(action.Action).U32(action.CasIndex);
            if (action.HasFlag)
            {
                writer.U8(action.Flag);
            }
            for (int i = 0; i < action.Strings.Length; i++)
            {
                if (!TryString(writer, action.Strings[i]))
                {
                    return new Packet();
                }
            }
            return new Packet { Opcode = OpItemAction, Body = writer.ToArray() };
        }

        /// <summary>
        /// The statistics request: <c>[u8 category][u16 len]begin[u16 len]end</c>. Text outside ASCII needs
        /// <paramref name="encoding"/>.
        /// </summary>
        public static Packet BuildStatistics(byte category, string begin, string end, Encoding? encoding = null)
        {
            if (begin == null)
            {
                throw new ArgumentNullException(nameof(begin));
            }
            if (end == null)
            {
                throw new ArgumentNullException(nameof(end));
            }
            return BuildStatistics(
                category,
                WireText.Encode(begin, encoding, nameof(begin)),
                WireText.Encode(end, encoding, nameof(end)));
        }

        /// <summary>The statistics request with the two dates as raw bytes.</summary>
        public static Packet BuildStatistics(byte category, ReadOnlySpan<byte> begin, ReadOnlySpan<byte> end)
        {
            BodyWriter writer = new BodyWriter().U8(category);
            if (!TryString(writer, begin) || !TryString(writer, end))
            {
                return new Packet();
            }
            return new Packet { Opcode = OpStatistics, Body = writer.ToArray() };
        }

        /// <summary>The list request: one zero byte.</summary>
        public static Packet BuildListRequest() =>
            new Packet { Opcode = OpListRequest, Body = new byte[] { 0 } };

        /// <summary>
        /// Reads the relay failure: <c>[u8 02][u16 body id][u16 inner opcode]</c>. A first byte other than 2 is
        /// refused. Trailing bytes are ignored.
        /// </summary>
        public static bool TryParseRelayError(Packet packet, [NotNullWhen(true)] out RelayError? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpRelayError)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte kind) || !reader.TryU16(out ushort bodyId) || !reader.TryU16(out ushort opcode))
            {
                error = "truncated 0xb203 failure body";
                return false;
            }
            if (kind != 0x02)
            {
                error = "0xb203 body is not a relay failure (first byte is not 02)";
                return false;
            }
            result = new RelayError(bodyId, opcode);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the chat session answer: <c>[u8 operation][u8 result]</c>. A result of 2 is a failure: operation 0
        /// still reads one u32, any other operation reads nothing. Otherwise operation 0 reads two u32, operation 1 one
        /// u32, operation 2 a u32 and a <c>[u16 len]</c> text whose over-long length is clamped to the bytes left, and
        /// any other operation reads nothing. Trailing bytes are ignored.
        /// </summary>
        public static bool TryParseChatSessionResult(Packet packet, [NotNullWhen(true)] out ChatSessionResult? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpChatSessionResult)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte operation) || !reader.TryU8(out byte status))
            {
                error = "truncated 0xb416 body";
                return false;
            }
            bool hasTail = false;
            bool hasText = false;
            uint id1 = 0;
            uint id2 = 0;
            byte[] text = Array.Empty<byte>();
            if (status == 2)
            {
                if (operation == 0)
                {
                    if (!reader.TryU32(out id1))
                    {
                        error = "truncated 0xb416 operation 0 failure tail (u32)";
                        return false;
                    }
                    hasTail = true;
                }
            }
            else
            {
                switch (operation)
                {
                    case 0:
                        if (!reader.TryU32(out id1) || !reader.TryU32(out id2))
                        {
                            error = "truncated 0xb416 operation 0 tail (two u32)";
                            return false;
                        }
                        hasTail = true;
                        break;
                    case 1:
                        if (!reader.TryU32(out id1))
                        {
                            error = "truncated 0xb416 operation 1 tail (u32)";
                            return false;
                        }
                        hasTail = true;
                        break;
                    case 2:
                        if (!reader.TryU32(out id1) || !TryClampedString(reader, out text))
                        {
                            error = "truncated 0xb416 operation 2 tail (u32 + string)";
                            return false;
                        }
                        hasTail = true;
                        hasText = true;
                        break;
                    default:
                        break;
                }
            }
            result = new ChatSessionResult(operation, status, hasTail, id1, id2, hasText, text);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the item event push: <c>[u8 event][u32 gmcall id]</c> and, for event 3 only, a <c>[u16 len]</c> text
        /// whose over-long length is clamped to the bytes left. Event 0 is accepted, 1 denied, 2 closed by the user
        /// and 3 opens the chat window. Trailing bytes are ignored.
        /// </summary>
        public static bool TryParseItemEvent(Packet packet, [NotNullWhen(true)] out ItemEvent? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpItemEvent)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte eventId) || !reader.TryU32(out uint gmcallId))
            {
                error = "truncated 0x3415 body";
                return false;
            }
            bool hasText = false;
            byte[] text = Array.Empty<byte>();
            if (eventId == 3)
            {
                if (!TryClampedString(reader, out text))
                {
                    error = "0x3415 event 3 has no readable [u16 len] chat text";
                    return false;
                }
                hasText = true;
            }
            result = new ItemEvent(eventId, gmcallId, hasText, text);
            error = null;
            return true;
        }

        /// <summary>Reads the list answer; the body is kept verbatim and any length is accepted.</summary>
        public static bool TryParseListResult(Packet packet, [NotNullWhen(true)] out RawResult? result, [NotNullWhen(false)] out string? error) =>
            TryParseRaw(packet, OpListResult, out result, out error);

        /// <summary>Reads the statistics answer; the body is kept verbatim and any length is accepted.</summary>
        public static bool TryParseStatisticsResult(Packet packet, [NotNullWhen(true)] out RawResult? result, [NotNullWhen(false)] out string? error) =>
            TryParseRaw(packet, OpStatisticsResult, out result, out error);

        /// <summary>Reads the chat log answer; the body is kept verbatim and any length is accepted.</summary>
        public static bool TryParseChatLogResult(Packet packet, [NotNullWhen(true)] out RawResult? result, [NotNullWhen(false)] out string? error) =>
            TryParseRaw(packet, OpChatLogResult, out result, out error);

        /// <summary>Reads the search answer; the body is kept verbatim and any length is accepted.</summary>
        public static bool TryParseSearchResult(Packet packet, [NotNullWhen(true)] out RawResult? result, [NotNullWhen(false)] out string? error) =>
            TryParseRaw(packet, OpSearchResult, out result, out error);

        /// <summary>Reads the free-text search answer; the body is kept verbatim and any length is accepted.</summary>
        public static bool TryParseQuerySearchResult(Packet packet, [NotNullWhen(true)] out RawResult? result, [NotNullWhen(false)] out string? error) =>
            TryParseRaw(packet, OpQuerySearchResult, out result, out error);

        /// <summary>Reads the item list answer; the body is kept verbatim and any length is accepted.</summary>
        public static bool TryParseItemList(Packet packet, [NotNullWhen(true)] out RawResult? result, [NotNullWhen(false)] out string? error) =>
            TryParseRaw(packet, OpItemList, out result, out error);

        /// <summary>Reads the character lookup answer; the body is kept verbatim and any length is accepted.</summary>
        public static bool TryParseCharLookup(Packet packet, [NotNullWhen(true)] out RawResult? result, [NotNullWhen(false)] out string? error) =>
            TryParseRaw(packet, OpCharLookupResult, out result, out error);

        /// <summary>Reads the flagged character lookup answer; the body is kept verbatim and any length is accepted.</summary>
        public static bool TryParseCharLookupFlagged(Packet packet, [NotNullWhen(true)] out RawResult? result, [NotNullWhen(false)] out string? error) =>
            TryParseRaw(packet, OpCharLookupFlaggedResult, out result, out error);

        private static bool TryParseRaw(Packet packet, ushort opcode, [NotNullWhen(true)] out RawResult? result, [NotNullWhen(false)] out string? error)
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
            result = new RawResult(packet.Body);
            error = null;
            return true;
        }

        /// <summary>Writes a <c>[u16 len]</c> string; false when it does not fit the u16 length prefix.</summary>
        private static bool TryString(BodyWriter writer, ReadOnlySpan<byte> value)
        {
            if (value.Length > MaxStringBytes)
            {
                return false;
            }
            writer.String(value);
            return true;
        }

        /// <summary>Reads a <c>[u16 len]</c> string whose over-long length is clamped to the bytes left.</summary>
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
