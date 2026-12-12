namespace Silkroad.Smc.Plugins.SrUserLog
{
    /// <summary>
    /// The 16-byte ODBC timestamp the log records share: six u16 (year, month, day, hour, minute, second) then
    /// a u32 fraction in nanoseconds.
    /// </summary>
    public sealed class LogTimestamp
    {
        internal LogTimestamp()
        {
        }

        internal LogTimestamp(ushort year, ushort month, ushort day, ushort hour, ushort minute, ushort second,
            uint fractionNs)
        {
            Year = year;
            Month = month;
            Day = day;
            Hour = hour;
            Minute = minute;
            Second = second;
            FractionNs = fractionNs;
        }

        /// <summary>The year.</summary>
        public ushort Year { get; }

        /// <summary>The month.</summary>
        public ushort Month { get; }

        /// <summary>The day.</summary>
        public ushort Day { get; }

        /// <summary>The hour.</summary>
        public ushort Hour { get; }

        /// <summary>The minute.</summary>
        public ushort Minute { get; }

        /// <summary>The second.</summary>
        public ushort Second { get; }

        /// <summary>The fraction in nanoseconds.</summary>
        public uint FractionNs { get; }
    }
}
