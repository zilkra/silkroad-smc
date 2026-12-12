using System.Collections.Generic;

namespace Silkroad.Smc.Plugins.SrUserLog
{
    /// <summary>A decoded 0x8018 server-event-log page.</summary>
    public sealed class ServerEventLogResult
    {
        internal ServerEventLogResult(byte result, byte extra, byte count, IReadOnlyList<ServerEventLogRecord> records,
            byte[] tail, bool hasTail)
        {
            Result = result;
            Extra = extra;
            Count = count;
            Records = records;
            Tail = tail;
            HasTail = hasTail;
        }

        /// <summary>The result byte; 2 means the query failed and the read stops there.</summary>
        public byte Result { get; }

        /// <summary>The header byte after the result.</summary>
        public byte Extra { get; }

        /// <summary>The record count of the page.</summary>
        public byte Count { get; }

        /// <summary>The records of the page.</summary>
        public IReadOnlyList<ServerEventLogRecord> Records { get; }

        /// <summary>The string after the records, raw bytes; empty when <see cref="HasTail"/> is false.</summary>
        public byte[] Tail { get; }

        /// <summary>True when the page carried the trailing string.</summary>
        public bool HasTail { get; }
    }
}
