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

        /// <summary>The item update push, the answer or broadcast of the 0x3414 item action (CAS.dll FUN_1000D260).</summary>
        public const ushort OpItemUpdate = 0x3415;

        /// <summary>The GM-call chat session event push (CAS.dll FUN_10005F00).</summary>
        public const ushort OpGmCallEvent = 0x3417;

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

        /// <summary>The longest query string the console accepts in the 0x741B search, in bytes.</summary>
        public const int MaxQueryChars = 20;

        /// <summary>The longest conversation text of the 0x7418 upload, in bytes (the console stops adding lines at 0xFA0).</summary>
        public const int MaxChatLogBytes = 4000;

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
        /// The chat log upload: <c>[u32 serial][u16 shard id][u16 len]character name[u16 len]conversation</c> (CAS.dll FUN_10005680).
        /// The console sends it when it closes a chat session: serial and shard id come from the session, the conversation is the
        /// chat lines joined, at most 4000 bytes. There is no account string. It WRITES on the server. It is an inner message;
        /// retail sends it as 0x600D framing, so the caller sends it with <see cref="SmcSession.RequestMassiveAsync"/>. A conversation
        /// over 4000 bytes gives an empty packet. Text outside ASCII needs <paramref name="encoding"/>.
        /// </summary>
        public static Packet BuildChatLogRequest(uint serial, ushort shardId, string characterName, string conversation, Encoding? encoding = null)
        {
            if (characterName == null)
            {
                throw new ArgumentNullException(nameof(characterName));
            }
            if (conversation == null)
            {
                throw new ArgumentNullException(nameof(conversation));
            }
            return BuildChatLogRequest(serial, shardId, WireText.Encode(characterName, encoding, nameof(characterName)),
                WireText.Encode(conversation, encoding, nameof(conversation)));
        }

        /// <summary>The chat log upload with the character name and the conversation as raw bytes.</summary>
        public static Packet BuildChatLogRequest(uint serial, ushort shardId, ReadOnlySpan<byte> characterName, ReadOnlySpan<byte> conversation)
        {
            if (conversation.Length > MaxChatLogBytes)
            {
                return new Packet();
            }
            BodyWriter writer = new BodyWriter().U32(serial).U16(shardId);
            if (!TryString(writer, characterName) || !TryString(writer, conversation))
            {
                return new Packet();
            }
            return new Packet { Opcode = OpChatLog, Body = writer.ToArray() };
        }

        /// <summary>
        /// The search request (CAS.dll FUN_10010700): <c>[str begin][str end][u8 category][u8 finish type][u16 shard id][u32 serial]
        /// [str report user][str report char][str target char]</c>. The dates are written like the console does,
        /// <c>%d-%d-%d %02d:%02d:%02d</c> (month and day not zero padded). 0xFF, 0xFF, 0xFFFF are "any". The server puts the
        /// strings into a database command, so a caller that sends text from another person must refuse a <c>'</c> in it.
        /// </summary>
        public static Packet BuildSearch(SearchRequest request)
        {
            if (request == null)
            {
                throw new ArgumentNullException(nameof(request));
            }
            BodyWriter writer = new BodyWriter();
            if (!TryString(writer, request.Begin) || !TryString(writer, request.End))
            {
                return new Packet();
            }
            writer.U8(request.Category).U8(request.FinishType).U16(request.ShardId).U32(request.Serial);
            if (!TryString(writer, request.ReportUser) || !TryString(writer, request.ReportChar) || !TryString(writer, request.TargetChar))
            {
                return new Packet();
            }
            return new Packet { Opcode = OpSearch, Body = writer.ToArray() };
        }

        /// <summary>
        /// The query search (CAS.dll FUN_10007F10): <c>[u16 shard id][u8 query by][str query][str begin][str end]</c>. The query is at most
        /// 20 bytes in the console; the dates are written like in <see cref="BuildSearch"/>. The server puts the strings into a database
        /// command, so a caller that sends text from another person must refuse a <c>'</c> in it. Text outside ASCII needs
        /// <paramref name="encoding"/>.
        /// </summary>
        public static Packet BuildSearchQuery(ushort shardId, byte queryBy, string query, string begin, string end, Encoding? encoding = null)
        {
            if (query == null)
            {
                throw new ArgumentNullException(nameof(query));
            }
            if (begin == null)
            {
                throw new ArgumentNullException(nameof(begin));
            }
            if (end == null)
            {
                throw new ArgumentNullException(nameof(end));
            }
            return BuildSearchQuery(shardId, queryBy, WireText.Encode(query, encoding, nameof(query)),
                WireText.Encode(begin, encoding, nameof(begin)), WireText.Encode(end, encoding, nameof(end)));
        }

        /// <summary>The query search with the three strings as raw bytes.</summary>
        public static Packet BuildSearchQuery(ushort shardId, byte queryBy, ReadOnlySpan<byte> query, ReadOnlySpan<byte> begin, ReadOnlySpan<byte> end)
        {
            BodyWriter writer = new BodyWriter().U16(shardId).U8(queryBy);
            if (!TryString(writer, query) || !TryString(writer, begin) || !TryString(writer, end))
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
        /// Reads the GM-call event push 0x3417 (CAS.dll FUN_10005F00): <c>[u8 event][u32 gmcall id]</c> and, for event 3 only, a
        /// <c>[u16 len]</c> text whose over-long length is clamped to the bytes left. Event 0 is accepted, 1 denied, 2 closed by the user
        /// and 3 opens the chat window. Trailing bytes are ignored.
        /// </summary>
        public static bool TryParseGmCallEvent(Packet packet, [NotNullWhen(true)] out GmCallEvent? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpGmCallEvent)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte eventId) || !reader.TryU32(out uint gmcallId))
            {
                error = "truncated 0x3417 body";
                return false;
            }
            bool hasText = false;
            byte[] text = Array.Empty<byte>();
            if (eventId == 3)
            {
                if (!TryClampedString(reader, out text))
                {
                    error = "0x3417 event 3 has no readable [u16 len] chat text";
                    return false;
                }
                hasText = true;
            }
            result = new GmCallEvent(eventId, gmcallId, hasText, text);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the item update push 0x3415, the answer or broadcast of the item action (CAS.dll FUN_1000D260): <c>[u8 code][u8 flag]</c>.
        /// Flag 2 is a failure and nothing more is read. Otherwise by code: 0 a new item, the rest of the body is the item row;
        /// 1 <c>[u32 cas index][u8 category]</c>; 2, 3, 4 <c>[u32 cas index][str][str]</c>; 5 <c>[u32 cas index]</c>; another code reads nothing more.
        /// Trailing bytes are ignored.
        /// </summary>
        public static bool TryParseItemUpdate(Packet packet, [NotNullWhen(true)] out ItemUpdate? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpItemUpdate)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte code) || !reader.TryU8(out byte flag))
            {
                error = "truncated 0x3415 body (code, flag)";
                return false;
            }
            uint casIndex = 0;
            byte category = 0;
            byte[] text1 = Array.Empty<byte>();
            byte[] text2 = Array.Empty<byte>();
            byte[] row = Array.Empty<byte>();
            if (flag != 2)
            {
                switch (code)
                {
                    case 0:
                        reader.TryBytes(reader.Remaining, out row);
                        if (row.Length == 0)
                        {
                            error = "0x3415 code 0 has no item row";
                            return false;
                        }
                        break;
                    case 1:
                        if (!reader.TryU32(out casIndex) || !reader.TryU8(out category))
                        {
                            error = "truncated 0x3415 code 1 body (cas index, category)";
                            return false;
                        }
                        break;
                    case 2:
                    case 3:
                    case 4:
                        if (!reader.TryU32(out casIndex) || !reader.TryString(out text1) || !reader.TryString(out text2))
                        {
                            error = "truncated 0x3415 body (cas index, two strings)";
                            return false;
                        }
                        break;
                    case 5:
                        if (!reader.TryU32(out casIndex))
                        {
                            error = "truncated 0x3415 code 5 body (cas index)";
                            return false;
                        }
                        break;
                    default:
                        break;
                }
            }
            result = new ItemUpdate(code, flag, casIndex, category, text1, text2, row);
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
