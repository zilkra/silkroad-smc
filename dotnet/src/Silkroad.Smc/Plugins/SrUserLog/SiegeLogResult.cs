using System.Collections.Generic;

namespace Silkroad.Smc.Plugins.SrUserLog
{
    /// <summary>A decoded 0x800E siege-log page.</summary>
    public sealed class SiegeLogResult
    {
        internal SiegeLogResult(byte result, byte extra, ushort count, IReadOnlyList<SiegeLogRecord> records,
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
        public ushort Count { get; }

        /// <summary>The records of the page.</summary>
        public IReadOnlyList<SiegeLogRecord> Records { get; }

        /// <summary>The string after the records, raw bytes; empty when <see cref="HasTail"/> is false.</summary>
        public byte[] Tail { get; }

        /// <summary>True when the page carried the trailing string.</summary>
        public bool HasTail { get; }
    }
}
