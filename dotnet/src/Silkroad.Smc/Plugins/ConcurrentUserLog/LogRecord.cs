namespace Silkroad.Smc.Plugins.ConcurrentUserLog
{
    /// <summary>A date-time as the database layer returns it (an ODBC timestamp): 16 bytes.</summary>
    public readonly struct LogTime
    {
        internal LogTime(short year, ushort month, ushort day, ushort hour, ushort minute, ushort second, uint fraction)
        {
            Year = year;
            Month = month;
            Day = day;
            Hour = hour;
            Minute = minute;
            Second = second;
            Fraction = fraction;
        }

        /// <summary>The year.</summary>
        public short Year { get; }

        /// <summary>The month, 1 to 12.</summary>
        public ushort Month { get; }

        /// <summary>The day of the month.</summary>
        public ushort Day { get; }

        /// <summary>The hour.</summary>
        public ushort Hour { get; }

        /// <summary>The minute.</summary>
        public ushort Minute { get; }

        /// <summary>The second.</summary>
        public ushort Second { get; }

        /// <summary>The fraction of the second.</summary>
        public uint Fraction { get; }
    }

    /// <summary>
    /// One 38-byte log row: begin time (+0), end time (+0x10), shard id (+0x20) and concurrent users (+0x22)
    /// (ConcurrentUserLog.dll FUN_10005ef0 and FUN_100016d0).
    /// </summary>
    public sealed class LogRecord
    {
        internal LogRecord(LogTime begin, LogTime end, ushort shardId, uint users)
        {
            Begin = begin;
            End = end;
            ShardId = shardId;
            Users = users;
        }

        /// <summary>The start of the sampled period.</summary>
        public LogTime Begin { get; }

        /// <summary>The end of the sampled period.</summary>
        public LogTime End { get; }

        /// <summary>The shard the count belongs to.</summary>
        public ushort ShardId { get; }

        /// <summary>The number of concurrent users.</summary>
        public uint Users { get; }
    }
}
