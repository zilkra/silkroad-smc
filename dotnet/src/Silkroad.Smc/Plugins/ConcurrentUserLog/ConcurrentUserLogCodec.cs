using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using Silkroad.Net;

namespace Silkroad.Smc.Plugins.ConcurrentUserLog
{
    /// <summary>
    /// The ConcurrentUserLog plugin of the console: the concurrent-user log viewer (one request, one answer), as a
    /// pure codec. The shared vectors in <c>vectors/&lt;game build&gt;/concurrent_user_log.txt</c> pin every message.
    /// The request goes straight to the GlobalManager.
    /// </summary>
    public static class ConcurrentUserLogCodec
    {
        /// <summary>The concurrent-user log request.</summary>
        public const ushort OpGetLog = 0x7412;

        /// <summary>The concurrent-user log answer.</summary>
        public const ushort OpLogResult = 0xb412;

        /// <summary>The length of one log record, in bytes.</summary>
        public const int RecordBytes = 38;

        /// <summary>The period of a request: "Per Hour".</summary>
        public const byte PeriodHour = 0;

        /// <summary>The period of a request: "Per Day".</summary>
        public const byte PeriodDay = 1;

        /// <summary>The period of a request: "Per Week".</summary>
        public const byte PeriodWeek = 2;

        /// <summary>The period of a request: "Per Month".</summary>
        public const byte PeriodMonth = 3;

        /// <summary>
        /// The 0x7412 log request: <c>[u16 shard id, 0 = all shards][u8 period][u16 len]begin[u16 len]end</c>
        /// (ConcurrentUserLog.dll FUN_10001510). The period is one of the four combo values 0 to 3. The date-times are
        /// text like <c>2026-1-2 03:04:05</c>.
        /// </summary>
        public static Packet BuildGetConcurrentUserLog(ushort shardId, byte period, string beginTime, string endTime, Encoding? encoding = null)
        {
            if (beginTime == null)
            {
                throw new ArgumentNullException(nameof(beginTime));
            }
            if (endTime == null)
            {
                throw new ArgumentNullException(nameof(endTime));
            }
            return BuildGetConcurrentUserLog(shardId, period, WireText.Encode(beginTime, encoding, nameof(beginTime)), WireText.Encode(endTime, encoding, nameof(endTime)));
        }

        /// <summary>The log request with the two date-time strings as raw bytes.</summary>
        public static Packet BuildGetConcurrentUserLog(ushort shardId, byte period, ReadOnlySpan<byte> beginTime, ReadOnlySpan<byte> endTime) =>
            new Packet
            {
                Opcode = OpGetLog,
                Body = new BodyWriter().U16(shardId).U8(period).String(beginTime).String(endTime).ToArray()
            };

        /// <summary>
        /// Reads the 0xB412 answer: <c>[u16 shard id]</c> then one block <c>{ [u8 01][38 byte record] }* [u8 00]</c>.
        /// There is no second block. Bytes after the block are ignored.
        /// </summary>
        public static bool TryParseGetConcurrentUserLog(Packet packet, [NotNullWhen(true)] out GetConcurrentUserLogResult? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpLogResult)
            {
                error = "not a 0xb412 concurrent-user-log answer";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU16(out ushort shardId))
            {
                error = "truncated header";
                return false;
            }
            List<LogRecord> records = new List<LogRecord>();
            if (!reader.TryU8(out byte more))
            {
                error = "truncated row flag";
                return false;
            }
            while (more != 0)
            {
                if (!TryTime(reader, out LogTime begin) || !TryTime(reader, out LogTime end) ||
                    !reader.TryU16(out ushort rowShard) || !reader.TryU32(out uint users))
                {
                    error = "truncated 38-byte record";
                    return false;
                }
                records.Add(new LogRecord(begin, end, rowShard, users));
                if (!reader.TryU8(out more))
                {
                    error = "truncated row flag";
                    return false;
                }
            }
            result = new GetConcurrentUserLogResult(shardId, records);
            error = null;
            return true;
        }

        private static bool TryTime(BodyReader reader, out LogTime time)
        {
            time = default;
            if (!reader.TryU16(out ushort year) || !reader.TryU16(out ushort month) || !reader.TryU16(out ushort day) ||
                !reader.TryU16(out ushort hour) || !reader.TryU16(out ushort minute) || !reader.TryU16(out ushort second) ||
                !reader.TryU32(out uint fraction))
            {
                return false;
            }
            time = new LogTime(unchecked((short)year), month, day, hour, minute, second, fraction);
            return true;
        }
    }
}
