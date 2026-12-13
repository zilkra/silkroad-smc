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
    /// 0x4019 reads the definition list and has no payload. 0x401B creates (action 0) or deletes (action 1) one schedule; the
    /// retail ShardManager acknowledges any other action, including the console's "update", without changing anything
    /// (SR_ShardManager.exe FUN_004729A0), so this library has no builder for it.
    /// </para>
    /// </summary>
    public static class SrSchedulerCodec
    {
        /// <summary>The inner request that lists the schedule definitions: 0x4019. It has no payload and is answered with 0x8019.</summary>
        public const ushort OpDefineList = 0x4019;

        /// <summary>The inner request that lists one definition's schedules: 0x401A.</summary>
        public const ushort OpScheduleList = 0x401a;

        /// <summary>The inner request that creates (action 0) or deletes (action 1) a schedule: 0x401B.</summary>
        public const ushort OpScheduleAction = 0x401b;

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

        /// <summary>The size of a schedule record: 0x913 bytes.</summary>
        public const int ScheduleRecordBytes = 0x913;

        /// <summary>The action byte of a 0x401B create.</summary>
        public const byte ActionCreate = 0;

        /// <summary>The action byte of a 0x401B delete.</summary>
        public const byte ActionDelete = 1;

        /// <summary>The 0x8020 result byte that means the rows follow.</summary>
        public const byte LogRowsFollow = 1;

        /// <summary>The 0x4019 request: the schedule definitions of the shard. The body is empty (SR_Scheduler.dll LAB_100033C0). It reads.</summary>
        public static Packet BuildScheduleDefineList()
        {
            return new Packet { Opcode = OpDefineList, Body = new byte[0] };
        }

        /// <summary>
        /// The 0x401B create: <c>[u8 0][u32 define index][u32 0][0x913 record]</c> (SR_Scheduler.dll FUN_10002FA0). The record is
        /// checked and completed like the console does (<see cref="PrepareScheduleRecord"/>) on a copy; its schedule index is sent
        /// as 0 and its define index as <paramref name="defineIndex"/>. An empty packet (opcode 0) means the check failed;
        /// <see cref="PrepareScheduleRecord"/> gives the reason. It writes on a live shard.
        /// </summary>
        public static Packet BuildScheduleCreate(uint defineIndex, ScheduleRecord record)
        {
            if (record == null)
            {
                throw new ArgumentNullException(nameof(record));
            }
            ScheduleRecord copy = record.Clone();
            if (!PrepareScheduleRecord(copy, out _))
            {
                return new Packet();
            }
            copy.ScheduleIndex = 0;
            copy.DefineIndex = defineIndex;
            BodyWriter writer = new BodyWriter();
            writer.U8(ActionCreate).U32(defineIndex).U32(0).Bytes(EncodeScheduleRecord(copy));
            return new Packet { Opcode = OpScheduleAction, Body = writer.ToArray() };
        }

        /// <summary>
        /// The 0x401B delete: <c>[u8 1][u32 define index][u32 schedule index][0x913 zero bytes]</c> (SR_Scheduler.dll FUN_10003C60).
        /// The server runs <c>DELETE FROM _Schedule WHERE ScheduleIdx = ...</c>.
        /// </summary>
        public static Packet BuildScheduleDelete(uint defineIndex, uint scheduleIndex)
        {
            BodyWriter writer = new BodyWriter();
            writer.U8(ActionDelete).U32(defineIndex).U32(scheduleIndex).Bytes(new byte[ScheduleRecordBytes]);
            return new Packet { Opcode = OpScheduleAction, Body = writer.ToArray() };
        }

        /// <summary>The 0x913 bytes of a record.</summary>
        public static byte[] EncodeScheduleRecord(ScheduleRecord record)
        {
            if (record == null)
            {
                throw new ArgumentNullException(nameof(record));
            }
            if (record.Param.Length != ScheduleRecord.ParamBytes || record.Description.Length != ScheduleRecord.DescriptionBytes)
            {
                throw new ArgumentException("Param must be 256 bytes and Description 2000 bytes.", nameof(record));
            }
            BodyWriter w = new BodyWriter();
            w.U32(record.ScheduleIndex).U32(record.DefineIndex);
            WriteTime(w, record.Start);
            WriteTime(w, record.End);
            w.U32(record.Type).U32(record.TypeData);
            w.U8(record.DayOfWeek).U8(record.Day).U8(record.Week).U8(record.Month);
            w.U8(record.StartHour).U8(record.StartMinute).U8(record.StartSecond);
            w.U32(record.DurationSeconds).U32(record.RepeatMinutes).U32(record.ActiveMinutes);
            w.Bytes(record.Param).Bytes(record.Description);
            return w.ToArray();
        }

        /// <summary>Reads a record from exactly 0x913 bytes.</summary>
        public static bool TryDecodeScheduleRecord(byte[] bytes, [NotNullWhen(true)] out ScheduleRecord? record)
        {
            record = null;
            if (bytes == null || bytes.Length != ScheduleRecordBytes)
            {
                return false;
            }
            if (!TryReadRecord(new BodyReader(bytes), out ScheduleRecord read))
            {
                return false;
            }
            record = read;
            return true;
        }

        /// <summary>
        /// The console's own check before it sends a create (SR_Scheduler.dll FUN_10001FA0), with its side effects: the hour,
        /// minute and second of both dates are cleared; for type 10 the start gets the time of day of StartHour/StartMinute/StartSecond
        /// and the end becomes start + duration + 10 seconds. Rules, in the console's order: duration above 0 (signed compare) for
        /// every type, then type 2: TypeData, Day; 3: DayOfWeek; 4: TypeData, Week, DayOfWeek; 5: Week, DayOfWeek; 6: Day;
        /// 7: TypeData, Month, Week, DayOfWeek; 8: TypeData, Month, Day; 9: RepeatMinutes, ActiveMinutes. Every listed value must be
        /// above 0 (signed compare). Type 1, 10 and any other value have no further rule. When a rule fails the record is only partly changed.
        /// </summary>
        public static bool PrepareScheduleRecord(ScheduleRecord record, [NotNullWhen(false)] out string? error)
        {
            if (record == null)
            {
                throw new ArgumentNullException(nameof(record));
            }
            record.Start.Hour = record.Start.Minute = record.Start.Second = 0;
            record.End.Hour = record.End.Minute = record.End.Second = 0;
            error = null;
            if ((int)record.DurationSeconds <= 0)
            {
                error = "Duration( 0 ) is wrong";
                return false;
            }
            const string term = "Type Term Value is wrong";
            switch (record.Type)
            {
                case 2:
                    return Need((int)record.TypeData > 0, term, out error) && Need(record.Day != 0, "Day Value is wrong", out error);
                case 3:
                    return Need(record.DayOfWeek != 0, "DayOfWeek Value is wrong", out error);
                case 4:
                    return Need((int)record.TypeData > 0, term, out error) && Need(record.Week != 0, "Week Value is wrong", out error) &&
                        Need(record.DayOfWeek != 0, "DayOfWeek Value is wrong", out error);
                case 5:
                    return Need(record.Week != 0, "Week Value is wrong", out error) && Need(record.DayOfWeek != 0, "DayOfWeek Value is wrong", out error);
                case 6:
                    return Need(record.Day != 0, "Day Value is wrong", out error);
                case 7:
                    return Need((int)record.TypeData > 0, term, out error) && Need(record.Month != 0, "Month Value is wrong", out error) &&
                        Need(record.Week != 0, "Week Value is wrong", out error) && Need(record.DayOfWeek != 0, "DayOfWeek Value is wrong", out error);
                case 8:
                    return Need((int)record.TypeData > 0, term, out error) && Need(record.Month != 0, "Month Value is wrong", out error) &&
                        Need(record.Day != 0, "Day Value is wrong", out error);
                case 9:
                    return Need((int)record.RepeatMinutes > 0, "Repeat Minute Value is wrong", out error) &&
                        Need((int)record.ActiveMinutes > 0, "Active Minute Value is wrong", out error);
                case 10:
                    record.Start.Hour = record.StartHour;
                    record.Start.Minute = record.StartMinute;
                    record.Start.Second = record.StartSecond;
                    long seconds = DaysFromCivil(record.Start.Year, record.Start.Month, record.Start.Day) * 86400L +
                        record.Start.Hour * 3600L + record.Start.Minute * 60L + record.Start.Second + record.DurationSeconds + 10L;
                    long days = seconds >= 0 ? seconds / 86400 : -((-seconds + 86399) / 86400);
                    long rest = seconds - days * 86400;
                    CivilFromDays(days, out long year, out long month, out long day);
                    record.End.Year = (ushort)year;
                    record.End.Month = (ushort)month;
                    record.End.Day = (ushort)day;
                    record.End.Hour = (ushort)(rest / 3600);
                    record.End.Minute = (ushort)(rest % 3600 / 60);
                    record.End.Second = (ushort)(rest % 60);
                    return true;
                default:
                    return true;
            }
        }

        private static bool Need(bool condition, string message, out string? error)
        {
            error = condition ? null : message;
            return condition;
        }

        // Days since 1970-01-01 of a civil date (proleptic Gregorian), and the reverse.
        private static long DaysFromCivil(long y, long m, long d)
        {
            y -= m <= 2 ? 1 : 0;
            long era = (y >= 0 ? y : y - 399) / 400;
            long yoe = y - era * 400;
            long doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
            long doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
            return era * 146097 + doe - 719468;
        }

        private static void CivilFromDays(long z, out long y, out long m, out long d)
        {
            z += 719468;
            long era = (z >= 0 ? z : z - 146096) / 146097;
            long doe = z - era * 146097;
            long yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
            y = yoe + era * 400;
            long doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
            long mp = (5 * doy + 2) / 153;
            d = doy - (153 * mp + 2) / 5 + 1;
            m = mp + (mp < 10 ? 3 : -9);
            y += m <= 2 ? 1 : 0;
        }

        private static void WriteTime(BodyWriter w, ScheduleTime t)
        {
            w.U16(t.Year).U16(t.Month).U16(t.Day).U16(t.Hour).U16(t.Minute).U16(t.Second).U32(t.Reserved);
        }

        internal static bool TryReadTime(BodyReader r, out ScheduleTime time)
        {
            time = new ScheduleTime();
            if (!r.TryU16(out ushort year) || !r.TryU16(out ushort month) || !r.TryU16(out ushort day) || !r.TryU16(out ushort hour) ||
                !r.TryU16(out ushort minute) || !r.TryU16(out ushort second) || !r.TryU32(out uint reserved))
            {
                return false;
            }
            time = new ScheduleTime { Year = year, Month = month, Day = day, Hour = hour, Minute = minute, Second = second, Reserved = reserved };
            return true;
        }

        private static bool TryReadRecord(BodyReader r, out ScheduleRecord record)
        {
            record = new ScheduleRecord();
            if (!r.TryU32(out uint scheduleIndex) || !r.TryU32(out uint defineIndex) || !TryReadTime(r, out ScheduleTime start) ||
                !TryReadTime(r, out ScheduleTime end) || !r.TryU32(out uint type) || !r.TryU32(out uint typeData) ||
                !r.TryU8(out byte dayOfWeek) || !r.TryU8(out byte day) || !r.TryU8(out byte week) || !r.TryU8(out byte month) ||
                !r.TryU8(out byte startHour) || !r.TryU8(out byte startMinute) || !r.TryU8(out byte startSecond) ||
                !r.TryU32(out uint duration) || !r.TryU32(out uint repeat) || !r.TryU32(out uint active) ||
                !r.TryBytes(ScheduleRecord.ParamBytes, out byte[] param) || !r.TryBytes(ScheduleRecord.DescriptionBytes, out byte[] description))
            {
                return false;
            }
            record = new ScheduleRecord
            {
                ScheduleIndex = scheduleIndex, DefineIndex = defineIndex, Start = start, End = end, Type = type, TypeData = typeData,
                DayOfWeek = dayOfWeek, Day = day, Week = week, Month = month, StartHour = startHour, StartMinute = startMinute,
                StartSecond = startSecond, DurationSeconds = duration, RepeatMinutes = repeat, ActiveMinutes = active,
                Param = param, Description = description
            };
            return true;
        }

        /// <summary>
        /// The 0x401A request: the definition index (the index of a 0x8019 row) as a u32 (SR_Scheduler.dll FUN_10003440).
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
        /// Reads the 0x8019 answer: <c>[u8 result][u32 server time][u8 more]</c>, then while more is not zero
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
            if (!reader.TryU8(out byte status) || !reader.TryU32(out uint serverTime) || !reader.TryU8(out byte more))
            {
                error = "truncated 0x8019 header (result, server time, more)";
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
            result = new DefineListResult(status, serverTime, rows);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the 0x801A answer: <c>[u8 result][u8 more]</c>, then while more is not zero one 0x913-byte record and <c>[u8 more]</c>
        /// (SR_Scheduler.dll FUN_10003F50). Trailing bytes after a zero flag are ignored.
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
            if (!reader.TryU8(out byte status) || !reader.TryU8(out byte more))
            {
                error = "truncated 0x801a header (result, more)";
                return false;
            }
            List<ScheduleRecord> rows = new List<ScheduleRecord>();
            while (more != 0)
            {
                if (!TryReadRecord(reader, out ScheduleRecord row))
                {
                    error = "truncated 0x801a schedule record";
                    return false;
                }
                rows.Add(row);
                if (!reader.TryU8(out more))
                {
                    error = "truncated 0x801a record terminator";
                    return false;
                }
            }
            result = new ScheduleListResult(status, rows);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the 0x801B answer typed: <c>[u8 result][u8 action][u32 define index][u32 schedule index][0x913 record]</c>
        /// (SR_Scheduler.dll LAB_100042F0). Bytes after the record are ignored.
        /// </summary>
        public static bool TryParseActionAnswer(Packet packet, [NotNullWhen(true)] out ActionAnswer? result,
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
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte status) || !reader.TryU8(out byte action) || !reader.TryU32(out uint defineIndex) ||
                !reader.TryU32(out uint scheduleIndex) || !TryReadRecord(reader, out ScheduleRecord record))
            {
                error = "truncated 0x801b body (result, action, define, schedule, record)";
                return false;
            }
            result = new ActionAnswer(status, action, defineIndex, scheduleIndex, record);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the 0x801B answer raw: only the opcode is checked and the body is kept verbatim. <see cref="TryParseActionAnswer"/> types it.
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
