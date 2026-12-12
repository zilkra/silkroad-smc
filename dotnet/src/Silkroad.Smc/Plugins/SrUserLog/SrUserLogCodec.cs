using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using Silkroad.Net;

namespace Silkroad.Smc.Plugins.SrUserLog
{
    /// <summary>
    /// The SR_UserLog plugin of the console (the shard user-log viewer), as a pure codec: five log queries
    /// and their five answers, plus the relay failure. The shared vectors in
    /// <c>vectors/&lt;game build&gt;/sr_user_log.txt</c> pin every message.
    /// <para>
    /// Four requests are relayed to a shard manager: the builders return the inner message and the caller
    /// sends it to the shard body. The SM log query (0x7404) goes straight to the division manager.
    /// </para>
    /// </summary>
    public static class SrUserLogCodec
    {
        /// <summary>The inner opcode of the cash-log query.</summary>
        public const ushort InnerCashLog = 0x400b;

        /// <summary>The inner opcode of the game-log query.</summary>
        public const ushort InnerGameLog = 0x4001;

        /// <summary>The inner opcode of the server-event-log query.</summary>
        public const ushort InnerServerEventLog = 0x4018;

        /// <summary>The inner opcode of the siege-log query.</summary>
        public const ushort InnerSiegeLog = 0x400e;

        /// <summary>The SM log query, sent directly to the division manager.</summary>
        public const ushort OpSmLog = 0x7404;

        /// <summary>The game-log answer.</summary>
        public const ushort OpGameLogAnswer = 0x8001;

        /// <summary>The cash-log answer.</summary>
        public const ushort OpCashLogAnswer = 0x800b;

        /// <summary>The server-event-log answer.</summary>
        public const ushort OpServerEventLogAnswer = 0x8018;

        /// <summary>The siege-log answer.</summary>
        public const ushort OpSiegeLogAnswer = 0x800e;

        /// <summary>The SM log answer.</summary>
        public const ushort OpSmLogAnswer = 0xb404;

        /// <summary>The relay-failure answer.</summary>
        public const ushort OpRelayError = 0xb203;

        /// <summary>The result byte of every answer that means the query failed.</summary>
        public const byte QueryFailed = 2;

        /// <summary>The fixed size of one 0x800B cash-log record.</summary>
        public const int CashRecordBytes = 0xa0;

        /// <summary>The fixed size of one 0xB404 SM-log record.</summary>
        public const int SmLogRecordBytes = 0x191;

        private const int DateShorts = 5;

        /// <summary>
        /// The inner 0x400B cash-log query: three <c>[u16 len]</c> strings and nothing else. The UI control
        /// that feeds each string is not visible in the export (CAPTURE_GATED).
        /// </summary>
        public static Packet BuildCashLogQuery(string text1, string text2, string text3, Encoding? encoding = null)
        {
            if (text1 == null)
            {
                throw new ArgumentNullException(nameof(text1));
            }
            if (text2 == null)
            {
                throw new ArgumentNullException(nameof(text2));
            }
            if (text3 == null)
            {
                throw new ArgumentNullException(nameof(text3));
            }
            return BuildCashLogQuery(WireText.Encode(text1, encoding, nameof(text1)), WireText.Encode(text2, encoding, nameof(text2)),
                WireText.Encode(text3, encoding, nameof(text3)));
        }

        /// <summary>The cash-log query with the three strings as raw bytes.</summary>
        public static Packet BuildCashLogQuery(ReadOnlySpan<byte> text1, ReadOnlySpan<byte> text2, ReadOnlySpan<byte> text3)
        {
            if (text1.Length > 0xffff || text2.Length > 0xffff || text3.Length > 0xffff)
            {
                return new Packet();
            }
            BodyWriter writer = new BodyWriter();
            writer.String(text1).String(text2).String(text3);
            return new Packet { Opcode = InnerCashLog, Body = writer.ToArray() };
        }

        /// <summary>
        /// The inner 0x4001 game-log query: <c>[u8 a][u8 b]</c>, four <c>[u16 len]</c> strings, then the u32
        /// marker 0x32 when asked and the u32 record limit when asked. A text over 65535 bytes gives an
        /// empty packet.
        /// </summary>
        public static Packet BuildGameLogQuery(GameLogQuery query)
        {
            if (query == null)
            {
                throw new ArgumentNullException(nameof(query));
            }
            BodyWriter writer = new BodyWriter();
            writer.U8(query.SelectorA).U8(query.SelectorB);
            if (!TryString(writer, query.Text1) || !TryString(writer, query.Text2) || !TryString(writer, query.Text3) ||
                !TryString(writer, query.Text4))
            {
                return new Packet();
            }
            if (query.HasMarker)
            {
                writer.U32(0x32);
            }
            if (query.HasLimit)
            {
                writer.U32(query.Limit);
            }
            return new Packet { Opcode = InnerGameLog, Body = writer.ToArray() };
        }

        /// <summary>
        /// The inner 0x4018 server-event-log query: <c>[u32 cursor][u32 event id][u8]</c> then the from and
        /// to date strings.
        /// </summary>
        public static Packet BuildServerEventLogQuery(uint field1, uint field2, byte field3, string text1, string text2, Encoding? encoding = null)
        {
            if (text1 == null)
            {
                throw new ArgumentNullException(nameof(text1));
            }
            if (text2 == null)
            {
                throw new ArgumentNullException(nameof(text2));
            }
            return BuildServerEventLogQuery(field1, field2, field3, WireText.Encode(text1, encoding, nameof(text1)),
                WireText.Encode(text2, encoding, nameof(text2)));
        }

        /// <summary>The server-event-log query with the two strings as raw bytes.</summary>
        public static Packet BuildServerEventLogQuery(uint field1, uint field2, byte field3, ReadOnlySpan<byte> text1,
            ReadOnlySpan<byte> text2)
        {
            if (text1.Length > 0xffff || text2.Length > 0xffff)
            {
                return new Packet();
            }
            BodyWriter writer = new BodyWriter();
            writer.U32(field1).U32(field2).U8(field3).String(text1).String(text2);
            return new Packet { Opcode = InnerServerEventLog, Body = writer.ToArray() };
        }

        /// <summary>The inner 0x400E siege-log query: <c>[u32 fortress][u8 category]</c> then the two date strings.</summary>
        public static Packet BuildSiegeLogQuery(uint fortressId, byte category, string from, string to, Encoding? encoding = null)
        {
            if (from == null)
            {
                throw new ArgumentNullException(nameof(from));
            }
            if (to == null)
            {
                throw new ArgumentNullException(nameof(to));
            }
            return BuildSiegeLogQuery(fortressId, category, WireText.Encode(from, encoding, nameof(from)), WireText.Encode(to, encoding, nameof(to)));
        }

        /// <summary>The siege-log query with the two strings as raw bytes.</summary>
        public static Packet BuildSiegeLogQuery(uint fortressId, byte category, ReadOnlySpan<byte> from, ReadOnlySpan<byte> to)
        {
            if (from.Length > 0xffff || to.Length > 0xffff)
            {
                return new Packet();
            }
            BodyWriter writer = new BodyWriter();
            writer.U32(fortressId).U8(category).String(from).String(to);
            return new Packet { Opcode = InnerSiegeLog, Body = writer.ToArray() };
        }

        /// <summary>The direct 0x7404 SM log query: <c>[u16 len]user id</c>, a category byte, then two date strings.</summary>
        public static Packet BuildSmLogQuery(string userId, byte category, string begin, string end, Encoding? encoding = null)
        {
            if (userId == null)
            {
                throw new ArgumentNullException(nameof(userId));
            }
            if (begin == null)
            {
                throw new ArgumentNullException(nameof(begin));
            }
            if (end == null)
            {
                throw new ArgumentNullException(nameof(end));
            }
            return BuildSmLogQuery(WireText.Encode(userId, encoding, nameof(userId)), category, WireText.Encode(begin, encoding, nameof(begin)),
                WireText.Encode(end, encoding, nameof(end)));
        }

        /// <summary>The SM log query with the three strings as raw bytes.</summary>
        public static Packet BuildSmLogQuery(ReadOnlySpan<byte> userId, byte category, ReadOnlySpan<byte> begin,
            ReadOnlySpan<byte> end)
        {
            if (userId.Length > 0xffff || begin.Length > 0xffff || end.Length > 0xffff)
            {
                return new Packet();
            }
            BodyWriter writer = new BodyWriter();
            writer.String(userId).U8(category).String(begin).String(end);
            return new Packet { Opcode = OpSmLog, Body = writer.ToArray() };
        }

        /// <summary>
        /// Reads the 0x800B cash-log page: <c>[u8 result]</c>; result 2 ends there, otherwise a flag byte and
        /// then per iteration a 0xA0 record followed by the next flag byte, a zero flag ending the page.
        /// Trailing bytes are ignored.
        /// </summary>
        public static bool TryParseCashLog(Packet packet, [NotNullWhen(true)] out CashLogResult? result,
            [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpCashLogAnswer)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte status))
            {
                error = "truncated result byte";
                return false;
            }
            List<CashLogRecord> records = new List<CashLogRecord>();
            if (status != QueryFailed)
            {
                if (!reader.TryU8(out byte more))
                {
                    error = "truncated continuation flag";
                    return false;
                }
                while (more != 0)
                {
                    if (!reader.TryBytes(CashRecordBytes, out byte[] raw))
                    {
                        error = "truncated log record";
                        return false;
                    }
                    ushort[] date = new ushort[DateShorts];
                    for (int i = 0; i < DateShorts; i++)
                    {
                        date[i] = (ushort)(raw[2 * i] | (raw[2 * i + 1] << 8));
                    }
                    records.Add(new CashLogRecord(date, raw));
                    if (!reader.TryU8(out more))
                    {
                        error = "truncated continuation flag";
                        return false;
                    }
                }
            }
            result = new CashLogResult(status, records);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the 0x8001 game-log page: <c>[u8 result]</c>; result 2 reads one error byte and stops,
        /// otherwise <c>[u8 type][u8 unused][u16 count]</c>, count records shaped by the type, then a trailing
        /// string when count is not zero. Trailing bytes are ignored.
        /// </summary>
        public static bool TryParseGameLog(Packet packet, [NotNullWhen(true)] out GameLogResult? result,
            [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpGameLogAnswer)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte status))
            {
                error = "truncated result byte";
                return false;
            }
            if (status == QueryFailed)
            {
                if (!reader.TryU8(out byte extra))
                {
                    error = "truncated error byte";
                    return false;
                }
                result = new GameLogResult(status, extra, 0, 0, 0, new List<GameLogRecord>(), Array.Empty<byte>(), false);
                error = null;
                return true;
            }
            if (!reader.TryU8(out byte type) || !reader.TryU8(out byte unused) || !reader.TryU16(out ushort count))
            {
                error = "truncated page header";
                return false;
            }
            List<GameLogRecord> records = new List<GameLogRecord>();
            for (ushort i = 0; i < count; i++)
            {
                int headSize;
                bool hasTail;
                switch (type)
                {
                    case 1:
                    case 3:
                        headSize = 0x10 + 1 + 4 + 4;
                        hasTail = false;
                        break;
                    case 2:
                    case 4:
                        headSize = 8 + 0x10 + 4 + 4 + 4;
                        hasTail = true;
                        break;
                    default:
                        headSize = 0;
                        hasTail = false;
                        break;
                }
                byte[] head = Array.Empty<byte>();
                byte[] text1 = Array.Empty<byte>();
                byte[] text2 = Array.Empty<byte>();
                byte[] tail = Array.Empty<byte>();
                if (headSize != 0 && !reader.TryBytes(headSize, out head))
                {
                    error = "truncated log record";
                    return false;
                }
                if (headSize != 0 && (!reader.TryString(out text1) || !reader.TryString(out text2)))
                {
                    error = "truncated record string";
                    return false;
                }
                if (hasTail && !reader.TryBytes(8, out tail))
                {
                    error = "truncated record tail";
                    return false;
                }
                records.Add(new GameLogRecord(type, head, text1, text2, tail));
            }
            byte[] pageTail = Array.Empty<byte>();
            bool hasPageTail = false;
            if (count != 0)
            {
                if (!reader.TryString(out pageTail))
                {
                    error = "truncated page string";
                    return false;
                }
                hasPageTail = true;
            }
            result = new GameLogResult(status, 0, type, unused, count, records, pageTail, hasPageTail);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the 0x8018 server-event-log page: <c>[u8 result]</c>; result 2 ends there, otherwise
        /// <c>[u8 extra][u8 count]</c>, then per record a u32 id, 16 bytes, a u32 server event id, a log-type
        /// byte and a string, then a trailing string when count is not zero. Trailing bytes are ignored.
        /// </summary>
        public static bool TryParseServerEventLog(Packet packet, [NotNullWhen(true)] out ServerEventLogResult? result,
            [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpServerEventLogAnswer)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte status))
            {
                error = "truncated result byte";
                return false;
            }
            if (status == QueryFailed)
            {
                result = new ServerEventLogResult(status, 0, 0, new List<ServerEventLogRecord>(), Array.Empty<byte>(), false);
                error = null;
                return true;
            }
            if (!reader.TryU8(out byte extra) || !reader.TryU8(out byte count))
            {
                error = "truncated page header";
                return false;
            }
            List<ServerEventLogRecord> records = new List<ServerEventLogRecord>();
            for (byte i = 0; i < count; i++)
            {
                if (!reader.TryU32(out uint id) || !reader.TryBytes(0x10, out byte[] data) ||
                    !reader.TryU32(out uint serverEventId) || !reader.TryU8(out byte logType) ||
                    !reader.TryString(out byte[] text))
                {
                    error = "truncated log record";
                    return false;
                }
                records.Add(new ServerEventLogRecord(id, data, serverEventId, logType, text));
            }
            byte[] pageTail = Array.Empty<byte>();
            bool hasPageTail = false;
            if (count != 0)
            {
                if (!reader.TryString(out pageTail))
                {
                    error = "truncated page string";
                    return false;
                }
                hasPageTail = true;
            }
            result = new ServerEventLogResult(status, extra, count, records, pageTail, hasPageTail);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the 0x800E siege-log page: <c>[u8 result]</c>; result 2 ends there, otherwise
        /// <c>[u8 extra][u16 count]</c>, then per record a u32, 16 bytes, a byte, three u32 and a string, then a
        /// trailing string when count is not zero. Trailing bytes are ignored.
        /// </summary>
        public static bool TryParseSiegeLog(Packet packet, [NotNullWhen(true)] out SiegeLogResult? result,
            [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpSiegeLogAnswer)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte status))
            {
                error = "truncated result byte";
                return false;
            }
            if (status == QueryFailed)
            {
                result = new SiegeLogResult(status, 0, 0, new List<SiegeLogRecord>(), Array.Empty<byte>(), false);
                error = null;
                return true;
            }
            if (!reader.TryU8(out byte extra) || !reader.TryU16(out ushort count))
            {
                error = "truncated page header";
                return false;
            }
            List<SiegeLogRecord> records = new List<SiegeLogRecord>();
            for (ushort i = 0; i < count; i++)
            {
                if (!reader.TryU32(out uint fortressId) || !reader.TryBytes(0x10, out byte[] data) ||
                    !reader.TryU8(out byte ev) || !reader.TryU32(out uint charId) || !reader.TryU32(out uint data1) ||
                    !reader.TryU32(out uint data2) || !reader.TryString(out byte[] text))
                {
                    error = "truncated log record";
                    return false;
                }
                records.Add(new SiegeLogRecord(fortressId, data, ev, charId, data1, data2, text));
            }
            byte[] pageTail = Array.Empty<byte>();
            bool hasPageTail = false;
            if (count != 0)
            {
                if (!reader.TryString(out pageTail))
                {
                    error = "truncated page string";
                    return false;
                }
                hasPageTail = true;
            }
            result = new SiegeLogResult(status, extra, count, records, pageTail, hasPageTail);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the 0xB404 SM log page: <c>[u8 result]</c>; result 2 ends there, otherwise a flag byte and
        /// then per iteration a 0x191 record followed by the next flag byte, a zero flag ending the page.
        /// Trailing bytes are ignored.
        /// </summary>
        public static bool TryParseSmLog(Packet packet, [NotNullWhen(true)] out SmLogResult? result,
            [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpSmLogAnswer)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte status))
            {
                error = "truncated result byte";
                return false;
            }
            List<SmLogRecord> records = new List<SmLogRecord>();
            if (status != QueryFailed)
            {
                if (!reader.TryU8(out byte more))
                {
                    error = "truncated continuation flag";
                    return false;
                }
                while (more != 0)
                {
                    if (!reader.TryBytes(SmLogRecordBytes, out byte[] raw))
                    {
                        error = "truncated log record";
                        return false;
                    }
                    byte category = raw[0x80];
                    byte[] userId = CStr(raw, 0, 0x80);
                    byte[] text = CStr(raw, 0x81, 0x100);
                    LogTimestamp time = LogTimestampAt(raw, 0x181);
                    records.Add(new SmLogRecord(category, userId, text, time, raw));
                    if (!reader.TryU8(out more))
                    {
                        error = "truncated continuation flag";
                        return false;
                    }
                }
            }
            result = new SmLogResult(status, records);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the 0xB203 relay failure: <c>[u8 kind][u16 body id][u16 inner opcode]</c>. A first byte other
        /// than 02 is refused. Trailing bytes are ignored.
        /// </summary>
        public static bool TryParseRelayError(Packet packet, [NotNullWhen(true)] out RelayError? result,
            [NotNullWhen(false)] out string? error)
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
        /// The 16-byte ODBC timestamp at <paramref name="offset"/>: six u16 (year, month, day, hour, minute,
        /// second) then a u32 fraction in nanoseconds. All zero when fewer than 16 bytes remain.
        /// </summary>
        public static LogTimestamp DecodeLogTimestamp(byte[] bytes, int offset)
        {
            if (bytes == null)
            {
                throw new ArgumentNullException(nameof(bytes));
            }
            if (offset < 0 || bytes.Length - offset < 16)
            {
                return new LogTimestamp();
            }
            return LogTimestampAt(bytes, offset);
        }

        /// <summary>
        /// The fields of a type 1 or 3 game-log record: its time, event id and two data words. False for any
        /// other record type or a head that is not 25 bytes.
        /// </summary>
        public static bool DecodeCharEvent(GameLogRecord record, [NotNullWhen(true)] out CharEventFields? fields)
        {
            if (record == null)
            {
                throw new ArgumentNullException(nameof(record));
            }
            fields = null;
            if ((record.Type != 1 && record.Type != 3) || record.Head.Length != 25)
            {
                return false;
            }
            fields = new CharEventFields(LogTimestampAt(record.Head, 0), record.Head[16],
                Le32(record.Head, 17), Le32(record.Head, 21));
            return true;
        }

        /// <summary>
        /// The fields of a type 2 or 4 game-log record: the serial, the time, the item fields and the gold
        /// tail. False for any other record type, a head that is not 36 bytes or a tail that is not 8 bytes.
        /// </summary>
        public static bool DecodeItemEvent(GameLogRecord record, [NotNullWhen(true)] out ItemEventFields? fields)
        {
            if (record == null)
            {
                throw new ArgumentNullException(nameof(record));
            }
            fields = null;
            if ((record.Type != 2 && record.Type != 4) || record.Head.Length != 36 || record.Tail.Length != 8)
            {
                return false;
            }
            fields = new ItemEventFields(Le64(record.Head, 0), LogTimestampAt(record.Head, 8),
                Le32(record.Head, 24), Le32(record.Head, 28), record.Head[32], record.Head[33], record.Head[34],
                record.Head[35], Le64(record.Tail, 0));
            return true;
        }

        private static bool TryString(BodyWriter writer, byte[]? value)
        {
            if (value == null || value.Length > 0xffff)
            {
                return false;
            }
            writer.String(value);
            return true;
        }

        private static LogTimestamp LogTimestampAt(byte[] bytes, int offset) => new LogTimestamp(
            (ushort)(bytes[offset] | (bytes[offset + 1] << 8)),
            (ushort)(bytes[offset + 2] | (bytes[offset + 3] << 8)),
            (ushort)(bytes[offset + 4] | (bytes[offset + 5] << 8)),
            (ushort)(bytes[offset + 6] | (bytes[offset + 7] << 8)),
            (ushort)(bytes[offset + 8] | (bytes[offset + 9] << 8)),
            (ushort)(bytes[offset + 10] | (bytes[offset + 11] << 8)),
            Le32(bytes, offset + 12));

        private static uint Le32(byte[] bytes, int offset) =>
            (uint)(bytes[offset] | (bytes[offset + 1] << 8) | (bytes[offset + 2] << 16) | (bytes[offset + 3] << 24));

        private static ulong Le64(byte[] bytes, int offset) => Le32(bytes, offset) | ((ulong)Le32(bytes, offset + 4) << 32);

        private static byte[] CStr(byte[] bytes, int offset, int max)
        {
            int length = 0;
            while (length < max && bytes[offset + length] != 0)
            {
                length++;
            }
            byte[] value = new byte[length];
            Array.Copy(bytes, offset, value, 0, length);
            return value;
        }
    }
}
