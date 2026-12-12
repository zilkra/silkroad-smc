using System.Collections.Generic;

namespace Silkroad.Smc.Plugins.SrUserLog
{
    /// <summary>A decoded 0x8001 game-log page.</summary>
    public sealed class GameLogResult
    {
        internal GameLogResult(byte result, byte extra, byte type, byte unused, ushort count,
            IReadOnlyList<GameLogRecord> records, byte[] tail, bool hasTail)
        {
            Result = result;
            Extra = extra;
            Type = type;
            Unused = unused;
            Count = count;
            Records = records;
            Tail = tail;
            HasTail = hasTail;
        }

        /// <summary>The result byte; 2 means the query failed.</summary>
        public byte Result { get; }

        /// <summary>The error byte after a result of 2; 0 otherwise.</summary>
        public byte Extra { get; }

        /// <summary>The page type.</summary>
        public byte Type { get; }

        /// <summary>The dead header byte the console overwrites with the count.</summary>
        public byte Unused { get; }

        /// <summary>The record count of the page.</summary>
        public ushort Count { get; }

        /// <summary>The records of the page.</summary>
        public IReadOnlyList<GameLogRecord> Records { get; }

        /// <summary>The string after the records, raw bytes; empty when <see cref="HasTail"/> is false.</summary>
        public byte[] Tail { get; }

        /// <summary>True when the page carried the trailing string.</summary>
        public bool HasTail { get; }
    }
}
