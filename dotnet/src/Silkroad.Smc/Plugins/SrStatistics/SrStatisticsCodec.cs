using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using Silkroad.Net;

namespace Silkroad.Smc.Plugins.SrStatistics
{
    /// <summary>
    /// The SR_Statistics plugin of the console (the per-shard statistics browser), as a pure codec: the report key
    /// request and the answer with its fixed-size records, plus the GlobalManager's relay failure. The shared
    /// vectors in <c>vectors/&lt;game build&gt;/sr_statistics.txt</c> pin every message.
    /// <para>
    /// The request is the shard-relayed inner 0x4005 message: the caller sends it to a shard with
    /// <see cref="SmcSession.RequestFromShardAsync"/>, which writes the <c>[u16 body id][u16 0x4005]</c> envelope.
    /// The 0x8005 answer arrives as a multi-part 0x600D message and is read here after the relay has reassembled it.
    /// </para>
    /// <para>
    /// A record is kept as raw bytes; only the leading name buffer and the kind 3 record
    /// (<see cref="DecodeLastLogout"/>) are decoded. Record sizes are the sizes the shard writes, which for kinds 2
    /// and 4 are larger than what the retail console reads; see <see cref="RecordSize"/>.
    /// </para>
    /// </summary>
    public static class SrStatisticsCodec
    {
        /// <summary>The inner report request: 0x4005.</summary>
        public const ushort OpReport = 0x4005;

        /// <summary>The report answer: 0x8005.</summary>
        public const ushort OpReportResult = 0x8005;

        /// <summary>The GlobalManager's relay failure: 0xB203.</summary>
        public const ushort OpRelayError = 0xB203;

        /// <summary>The gold-amount report kind.</summary>
        public const byte KindGoldAmount = 1;

        /// <summary>The level-distribution report kind.</summary>
        public const byte KindLevelDistribution = 2;

        /// <summary>The last-logout report kind.</summary>
        public const byte KindCharLastLogout = 3;

        /// <summary>The level-ranking report kind.</summary>
        public const byte KindLevelRanking = 4;

        /// <summary>The gold-by-level-bound report kind.</summary>
        public const byte KindGoldByLevelBound = 5;

        /// <summary>The guild report kind.</summary>
        public const byte KindGuild = 6;

        /// <summary>The character-gold-ranking report kind.</summary>
        public const byte KindCharGoldRanking = 7;

        /// <summary>The cash-item ranking report kind.</summary>
        public const byte KindCashItemRanking = 8;

        /// <summary>The character-type-distribution report kind.</summary>
        public const byte KindCharTypeDistribution = 9;

        /// <summary>The user-gold-ranking report kind.</summary>
        public const byte KindUserGoldRanking = 10;

        /// <summary>The current-trijob-rewards report kind.</summary>
        public const byte KindCurrentTrijobRewards = 0x0b;

        /// <summary>The gold-increment-by-trade report kind.</summary>
        public const byte KindGoldIncrementByTrade = 0x0d;

        /// <summary>The training-camp-ranking report kind.</summary>
        public const byte KindTrainingCampRanking = 0x19;

        /// <summary>The result byte of a failed report: 2.</summary>
        public const byte ReportFailure = 2;

        /// <summary>
        /// The 0x4005 report key request: <c>[u8 kind]</c>, then the tail of that kind. Kind 2 is the distribution,
        /// kind 3 is the date then the constant 5, kind 5 is the constant 5, kinds 4, 7 and 10 are the constant 100
        /// (retail writes these constants, they are not arguments), kind 8 is two dates and kind 0xD is the
        /// resolution and two dates. Every other kind is the kind byte alone. A date over the u16 length prefix gives
        /// an empty packet.
        /// </summary>
        public static Packet BuildStatisticsQuery(StatisticsQuery query)
        {
            if (query == null)
            {
                throw new ArgumentNullException(nameof(query));
            }
            BodyWriter writer = new BodyWriter();
            writer.U8(query.Kind);
            switch (query.Kind)
            {
                case KindLevelDistribution:
                    writer.U8(query.Distribution);
                    break;
                case KindCharLastLogout:
                    if (!TryString(writer, query.Date1))
                    {
                        return new Packet();
                    }
                    writer.U8(5);
                    break;
                case KindGoldByLevelBound:
                    writer.U8(5);
                    break;
                case KindLevelRanking:
                case KindCharGoldRanking:
                case KindUserGoldRanking:
                    writer.U8(100);
                    break;
                case KindCashItemRanking:
                    if (!TryString(writer, query.Date1) || !TryString(writer, query.Date2))
                    {
                        return new Packet();
                    }
                    break;
                case KindGoldIncrementByTrade:
                    writer.U8(query.Resolution);
                    if (!TryString(writer, query.Date1) || !TryString(writer, query.Date2))
                    {
                        return new Packet();
                    }
                    break;
                default:
                    break;
            }
            return new Packet { Opcode = OpReport, Body = writer.ToArray() };
        }

        /// <summary>
        /// The fixed size of one record of the kind, as the shard writes it. Kind 2 is 14 bytes (the retail console
        /// reads 6) and kind 4 is 0x4b bytes (the console reads 0x4a); the extra bytes are zero padding, and the
        /// console therefore shows only the first row of those two kinds. 0 means the switch has no case for the
        /// kind, so nothing follows the kind byte and the list stays empty.
        /// </summary>
        public static int RecordSize(byte kind)
        {
            switch (kind)
            {
                case KindGoldAmount: return 0x10;
                case KindLevelDistribution: return 0x0e;
                case KindCharLastLogout: return 0x2a;
                case KindLevelRanking: return 0x4b;
                case KindGoldByLevelBound: return 0x16;
                case KindGuild: return 0x44;
                case KindCharGoldRanking: return 0x48;
                case KindCashItemRanking: return 8;
                case KindCharTypeDistribution: return 8;
                case KindUserGoldRanking: return 0x88;
                case KindCurrentTrijobRewards: return 9;
                case KindGoldIncrementByTrade: return 0x38;
                case KindTrainingCampRanking: return 0x45;
                default: return 0;
            }
        }

        /// <summary>
        /// Reads the 0x8005 report: <c>[u8 result]</c>; when it is 2, one <c>[u8 error code]</c> and nothing else;
        /// otherwise <c>[u8 kind]</c>, then <c>[u8 more]</c> and per record the fixed-size records, each followed by
        /// the next continuation byte, until a zero flag. A kind the switch has no case for ends after its byte.
        /// Trailing bytes after a zero flag are ignored.
        /// </summary>
        public static bool TryParseReport(Packet packet, [NotNullWhen(true)] out ReportResult? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpReportResult)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte status))
            {
                error = "truncated 0x8005 body (result)";
                return false;
            }
            if (status == ReportFailure)
            {
                if (!reader.TryU8(out byte errorCode))
                {
                    error = "truncated 0x8005 failure tail (error code)";
                    return false;
                }
                result = new ReportResult(status, errorCode, false, 0, Array.Empty<ReportRow>());
                error = null;
                return true;
            }
            if (!reader.TryU8(out byte kind))
            {
                error = "truncated 0x8005 success body (kind)";
                return false;
            }
            int record = RecordSize(kind);
            if (record == 0)
            {
                result = new ReportResult(status, 0, true, kind, Array.Empty<ReportRow>());
                error = null;
                return true;
            }
            if (!reader.TryU8(out byte more))
            {
                error = "truncated 0x8005 record flag";
                return false;
            }
            List<ReportRow> rows = new List<ReportRow>();
            while (more != 0)
            {
                if (!reader.TryBytes(record, out byte[] raw))
                {
                    error = "0x8005 kind " + kind.ToString(System.Globalization.CultureInfo.InvariantCulture) + " has " +
                        reader.Remaining.ToString(System.Globalization.CultureInfo.InvariantCulture) +
                        " bytes left where the shard's record is " +
                        record.ToString(System.Globalization.CultureInfo.InvariantCulture) + " bytes";
                    return false;
                }
                byte[] name = Array.Empty<byte>();
                byte[] detail = Array.Empty<byte>();
                if (kind == KindLevelRanking || kind == KindGuild || kind == KindCharGoldRanking ||
                         kind == KindUserGoldRanking)
                {
                    name = CStr(raw, 0, raw.Length);
                }
                else if (kind == KindTrainingCampRanking)
                {
                    name = CStr(raw, 4, raw.Length - 4);
                }
                rows.Add(new ReportRow(name, detail, raw));
                if (!reader.TryU8(out more))
                {
                    error = "truncated 0x8005 record terminator";
                    return false;
                }
            }
            result = new ReportResult(status, 0, true, kind, rows);
            error = null;
            return true;
        }

        /// <summary>
        /// The text retail's console prints after "query error : " for an error code of a failed report: 2 "unknown",
        /// 3 "invalid operation", 4 "cannot find target", 5 and 7 "db query failed", 6 "cannot find character",
        /// 8 "invalid session id", 9 "invalid overlap id", 12 "invalid storage type", every other code
        /// "invalid Error Code(code)". The shard sends 4 when the query returned no rows, 7 when running it failed
        /// and 10 when it does not know the kind.
        /// </summary>
        public static string ReportErrorText(byte code)
        {
            switch (code)
            {
                case 2: return "unknown";
                case 3: return "invalid operation";
                case 4: return "cannot find target";
                case 5: return "db query failed";
                case 6: return "cannot find character";
                case 7: return "db query failed";
                case 8: return "invalid session id";
                case 9: return "invalid overlap id";
                case 12: return "invalid storage type";
                default: return "invalid Error Code(" + code.ToString(System.Globalization.CultureInfo.InvariantCulture) + ")";
            }
        }

        /// <summary>
        /// A 16-byte record timestamp (six u16 year, month, day, hour, minute, second, then a u32 fraction) written
        /// the way retail writes it: <c>year-MM-dd hh:mm:ss</c> with two digits for all but the year.
        /// </summary>
        public static string Timestamp16Text(byte[] record, int offset)
        {
            if (record == null)
            {
                throw new ArgumentNullException(nameof(record));
            }
            if (offset < 0 || offset + 16 > record.Length)
            {
                throw new ArgumentOutOfRangeException(nameof(offset));
            }
            int Field(int i) => record[offset + i] | (record[offset + i + 1] << 8);
            return string.Format(System.Globalization.CultureInfo.InvariantCulture, "{0}-{1:D2}-{2:D2} {3:D2}:{4:D2}:{5:D2}",
                Field(0), Field(2), Field(4), Field(6), Field(8), Field(10));
        }

        /// <summary>
        /// Decodes a kind 3 (Char LastLogout) record of 0x2a bytes: two 16-byte timestamps, two level bytes and two
        /// u32 counts. Returns null when the record is not 0x2a bytes.
        /// </summary>
        public static LastLogoutRecord? DecodeLastLogout(ReportRow row)
        {
            if (row == null)
            {
                throw new ArgumentNullException(nameof(row));
            }
            byte[] b = row.Bytes;
            if (b.Length != 0x2a)
            {
                return null;
            }
            return new LastLogoutRecord(Timestamp16Text(b, 0), Timestamp16Text(b, 0x10), b[0x20], b[0x21],
                BitConverter.ToUInt32(b, 0x22), BitConverter.ToUInt32(b, 0x26));
        }

        /// <summary>
        /// Reads the 0xB203 relay failure: <c>{u8 02, u16 target body, u16 inner opcode}</c>. A body under five bytes
        /// or one whose first byte is not 2 is refused. Bytes after the fifth are ignored.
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

        private static bool TryString(BodyWriter writer, byte[]? value)
        {
            if (value == null || value.Length > 0xffff)
            {
                return false;
            }
            writer.String(value);
            return true;
        }

        private static byte[] CStr(byte[] record, int offset, int cap)
        {
            int limit = Math.Min(record.Length, offset + cap);
            int length = 0;
            while (offset + length < limit && record[offset + length] != 0)
            {
                length++;
            }
            byte[] value = new byte[length];
            Array.Copy(record, offset, value, 0, length);
            return value;
        }
    }
}
