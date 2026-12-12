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

        /// <summary>
        /// The 0x7412 log request: <c>[u16 period][u8 shard index][u16 len]begin[u16 len]end</c>. CAPTURE_GATED: the
        /// period's width is not proven; a u16 is the best-supported reading.
        /// </summary>
        public static Packet BuildGetConcurrentUserLog(ushort period, byte shardIndex, string beginTime, string endTime, Encoding? encoding = null)
        {
            if (beginTime == null)
            {
                throw new ArgumentNullException(nameof(beginTime));
            }
            if (endTime == null)
            {
                throw new ArgumentNullException(nameof(endTime));
            }
            return BuildGetConcurrentUserLog(period, shardIndex, WireText.Encode(beginTime, encoding, nameof(beginTime)), WireText.Encode(endTime, encoding, nameof(endTime)));
        }

        /// <summary>The log request with the two date-time strings as raw bytes.</summary>
        public static Packet BuildGetConcurrentUserLog(ushort period, byte shardIndex, ReadOnlySpan<byte> beginTime, ReadOnlySpan<byte> endTime) =>
            new Packet
            {
                Opcode = OpGetLog,
                Body = new BodyWriter().U16(period).U8(shardIndex).String(beginTime).String(endTime).ToArray()
            };

        /// <summary>
        /// Reads the 0xB412 answer: <c>[u16 header]</c>; when the header is 0, a per-shard block
        /// <c>[u8 more] { [38 bytes][u8 more] }*</c>, then the per-period block of the same shape. A header 0 answer
        /// that ends right after the per-shard block is complete (the retail answer has no per-period flag there).
        /// Bytes after the period block are ignored.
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
            if (!reader.TryU16(out ushort header))
            {
                error = "truncated header";
                return false;
            }
            List<ShardLog> shards = new List<ShardLog>();
            if (header == 0)
            {
                if (!reader.TryU8(out byte more))
                {
                    error = "truncated per-shard flag";
                    return false;
                }
                while (more != 0)
                {
                    if (!reader.TryBytes(RecordBytes, out byte[] raw))
                    {
                        error = "truncated 38-byte per-shard record";
                        return false;
                    }
                    shards.Add(new ShardLog(new LogRecord(raw)));
                    if (!reader.TryU8(out more))
                    {
                        error = "truncated per-shard flag";
                        return false;
                    }
                }
            }
            List<PeriodLog> periods = new List<PeriodLog>();
            if (header == 0 && reader.Remaining == 0)
            {
                result = new GetConcurrentUserLogResult(header, shards, periods);
                error = null;
                return true;
            }
            if (!reader.TryU8(out byte periodMore))
            {
                error = "truncated per-period flag";
                return false;
            }
            while (periodMore != 0)
            {
                if (!reader.TryBytes(RecordBytes, out byte[] raw))
                {
                    error = "truncated 38-byte per-period record";
                    return false;
                }
                periods.Add(new PeriodLog(new LogRecord(raw)));
                if (!reader.TryU8(out periodMore))
                {
                    error = "truncated per-period flag";
                    return false;
                }
            }
            result = new GetConcurrentUserLogResult(header, shards, periods);
            error = null;
            return true;
        }
    }
}
