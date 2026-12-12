using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using Silkroad.Net;

namespace Silkroad.Smc.Plugins.SrScheduler
{
    /// <summary>
    /// The SR_Scheduler plugin of the console (the shard schedule editor and schedule log viewer), as a pure codec:
    /// the four inner requests and the answers to all of them plus the GlobalManager's relay failure. The shared
    /// vectors in <c>vectors/&lt;game build&gt;/sr_scheduler.txt</c> pin every message.
    /// <para>
    /// The requests are the shard-relayed inner messages: the caller sends them to a shard with
    /// <see cref="SmcSession.RequestFromShardAsync"/>, which writes the <c>[u16 body id][u16 opcode]</c> envelope.
    /// The answers arrive as multi-part 0x600D messages and are read here after the relay has reassembled them.
    /// </para>
    /// <para>
    /// The field widths of the 0x4019 and 0x401B requests and the 0x401A definition index are not confirmed against
    /// a server; the values are caller arguments and the builder uses the widths the console uses.
    /// </para>
    /// </summary>
    public static class SrSchedulerCodec
    {
        /// <summary>The inner request that the 0x8019 answer replies to: 0x4019, inferred from the handler table.</summary>
        public const ushort OpScheduleCreate = 0x4019;

        /// <summary>The inner request that lists one definition's schedules: 0x401A.</summary>
        public const ushort OpScheduleList = 0x401a;

        /// <summary>The inner request that updates the selected schedule: 0x401B.</summary>
        public const ushort OpScheduleUpdate = 0x401b;

        /// <summary>The inner request that reads a schedule log: 0x4020.</summary>
        public const ushort OpScheduleLog = 0x4020;

        /// <summary>The answer to the 0x4019 request: 0x8019.</summary>
        public const ushort OpDefineListResult = 0x8019;

        /// <summary>The answer to the 0x401A request: 0x801A.</summary>
        public const ushort OpScheduleListResult = 0x801a;

        /// <summary>The answer to the 0x401B request: 0x801B.</summary>
        public const ushort OpActionResult = 0x801b;

        /// <summary>The answer to the 0x4020 request: 0x8020.</summary>
        public const ushort OpLogResult = 0x8020;

        /// <summary>The GlobalManager's relay failure: 0xB203.</summary>
        public const ushort OpRelayError = 0xb203;

        /// <summary>The fixed size of a definition name buffer in the 0x8019 answer.</summary>
        public const int DefineNameBytes = 124;

        /// <summary>The fixed size of a definition description buffer in the 0x8019 answer.</summary>
        public const int DefineDescBytes = 2000;

        /// <summary>The fixed size of the occurrence-time block in the 0x8020 answer.</summary>
        public const int OccurrenceTimeBytes = 16;

        /// <summary>The 0x8020 result byte that means the rows follow.</summary>
        public const byte LogRowsFollow = 1;

        /// <summary>
        /// The 0x4019 request: four u32 payload fields, one of them the selected definition index. The widths and
        /// meanings of the fields are not confirmed against a server.
        /// </summary>
        public static Packet BuildScheduleCreate(ScheduleCreateRequest request)
        {
            if (request == null)
            {
                throw new ArgumentNullException(nameof(request));
            }
            BodyWriter writer = new BodyWriter();
            writer.U32(request.Field1).U32(request.DefineIndex).U32(request.Field3).U32(request.Field4);
            return new Packet { Opcode = OpScheduleCreate, Body = writer.ToArray() };
        }

        /// <summary>
        /// The 0x401B request: one byte, then three u32 fields, one of them the schedule index. The widths and
        /// meanings of the fields are not confirmed against a server.
        /// </summary>
        public static Packet BuildScheduleUpdate(ScheduleUpdateRequest request)
        {
            if (request == null)
            {
                throw new ArgumentNullException(nameof(request));
            }
            BodyWriter writer = new BodyWriter();
            writer.U8(request.Field1).U32(request.Field2).U32(request.ScheduleIndex).U32(request.Field4);
            return new Packet { Opcode = OpScheduleUpdate, Body = writer.ToArray() };
        }

        /// <summary>
        /// The 0x401A request: the definition index as a u32. Its width is not confirmed against a server.
        /// </summary>
        public static Packet BuildScheduleList(uint defineIndex)
        {
            BodyWriter writer = new BodyWriter();
            writer.U32(defineIndex);
            return new Packet { Opcode = OpScheduleList, Body = writer.ToArray() };
        }

        /// <summary>
        /// The 0x4020 request: <c>[u16 len]begin time</c><c>[u16 len]end time</c>. A time over 65535 bytes gives an
        /// empty packet. Text outside ASCII needs <paramref name="encoding"/>.
        /// </summary>
        public static Packet BuildScheduleLog(string beginTime, string endTime, Encoding? encoding = null)
        {
            if (beginTime == null)
            {
                throw new ArgumentNullException(nameof(beginTime));
            }
            if (endTime == null)
            {
                throw new ArgumentNullException(nameof(endTime));
            }
            return BuildScheduleLog(WireText.Encode(beginTime, encoding, nameof(beginTime)),
                WireText.Encode(endTime, encoding, nameof(endTime)));
        }

        /// <summary>The 0x4020 request with both times as raw bytes.</summary>
        public static Packet BuildScheduleLog(ReadOnlySpan<byte> beginTime, ReadOnlySpan<byte> endTime)
        {
            BodyWriter writer = new BodyWriter();
            if (!TryString(writer, beginTime) || !TryString(writer, endTime))
            {
                return new Packet();
            }
            return new Packet { Opcode = OpScheduleLog, Body = writer.ToArray() };
        }

        /// <summary>
        /// Reads the 0x8019 answer: <c>[u8 result][u32 count][u8 more]</c>, then while more is not zero
        /// <c>[u32 index][char name[124]][char description[2000]][u8 more]</c>. The name and description are cut at
        /// the first NUL. Trailing bytes after a zero flag are ignored.
        /// </summary>
        public static bool TryParseDefineList(Packet packet, [NotNullWhen(true)] out DefineListResult? result,
            [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpDefineListResult)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte status) || !reader.TryU32(out uint count) || !reader.TryU8(out byte more))
            {
                error = "truncated 0x8019 header (result, count, more)";
                return false;
            }
            List<DefineRow> rows = new List<DefineRow>();
            while (more != 0)
            {
                if (!reader.TryU32(out uint index) || !TryFixedText(reader, DefineNameBytes, out byte[] name) ||
                    !TryFixedText(reader, DefineDescBytes, out byte[] description))
                {
                    error = "truncated 0x8019 record (index, name, description)";
                    return false;
                }
                rows.Add(new DefineRow(index, name, description));
                if (!reader.TryU8(out more))
                {
                    error = "truncated 0x8019 record terminator";
                    return false;
                }
            }
            result = new DefineListResult(status, count, rows);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the 0x801A answer: two bytes. The record loop is not confirmed against a server, so nothing after
        /// them is interpreted and trailing bytes are ignored.
        /// </summary>
        public static bool TryParseScheduleList(Packet packet, [NotNullWhen(true)] out ScheduleListResult? result,
            [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpScheduleListResult)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte field1) || !reader.TryU8(out byte field2))
            {
                error = "truncated 0x801a body (two 1-byte fields)";
                return false;
            }
            result = new ScheduleListResult(field1, field2);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the 0x801B answer. Its handler was never recovered in a form that shows a field, so only the opcode
        /// is checked and the body is kept verbatim.
        /// </summary>
        public static bool TryParseActionResult(Packet packet, [NotNullWhen(true)] out RawResult? result,
            [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpActionResult)
            {
                error = "wrong opcode";
                return false;
            }
            result = new RawResult(packet.Body);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the 0x8020 answer: <c>[u8 result][u8 more]</c>; rows are read only when the result is 1. Each row is
        /// <c>[u32 log index][[u16 len] server type][u32 server body][[u16 len] define name][u32 schedule index]
        /// [[u16 len] occurrence type][16-byte occurrence time]</c>, then the next continuation byte. Trailing bytes
        /// after a zero flag are ignored.
        /// </summary>
        public static bool TryParseLogList(Packet packet, [NotNullWhen(true)] out LogResult? result,
            [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpLogResult)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte status) || !reader.TryU8(out byte more))
            {
                error = "truncated 0x8020 header (result, more)";
                return false;
            }
            List<LogRow> rows = new List<LogRow>();
            if (status != LogRowsFollow)
            {
                result = new LogResult(status, rows);
                error = null;
                return true;
            }
            while (more != 0)
            {
                if (!reader.TryU32(out uint logIndex) || !reader.TryString(out byte[] serverType) ||
                    !reader.TryU32(out uint serverBodyId) || !reader.TryString(out byte[] defineName) ||
                    !reader.TryU32(out uint scheduleIndex) || !reader.TryString(out byte[] occurrenceType) ||
                    !reader.TryBytes(OccurrenceTimeBytes, out byte[] occurrenceTime))
                {
                    error = "truncated 0x8020 record";
                    return false;
                }
                rows.Add(new LogRow(logIndex, serverType, serverBodyId, defineName, scheduleIndex, occurrenceType,
                    occurrenceTime));
                if (!reader.TryU8(out more))
                {
                    error = "truncated 0x8020 record terminator";
                    return false;
                }
            }
            result = new LogResult(status, rows);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the 0xB203 relay failure: <c>{u8 02, u16 target body, u16 inner opcode}</c>. A body under five bytes
        /// or one whose first byte is not 2 is refused. Bytes after the fifth are ignored.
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
            if (!reader.TryU8(out byte first) || !reader.TryU16(out ushort bodyId) || !reader.TryU16(out ushort opcode))
            {
                error = "truncated 0xb203 failure body";
                return false;
            }
            if (first != 0x02)
            {
                error = "0xb203 body is not a relay failure (first byte is not 02)";
                return false;
            }
            result = new RelayError(bodyId, opcode);
            error = null;
            return true;
        }

        private static bool TryString(BodyWriter writer, ReadOnlySpan<byte> value)
        {
            if (value.Length > 0xffff)
            {
                return false;
            }
            writer.String(value);
            return true;
        }

        private static bool TryFixedText(BodyReader reader, int count, out byte[] value)
        {
            if (!reader.TryBytes(count, out byte[] raw))
            {
                value = Array.Empty<byte>();
                return false;
            }
            int length = 0;
            while (length < raw.Length && raw[length] != 0)
            {
                length++;
            }
            value = new byte[length];
            Array.Copy(raw, value, length);
            return true;
        }
    }
}
