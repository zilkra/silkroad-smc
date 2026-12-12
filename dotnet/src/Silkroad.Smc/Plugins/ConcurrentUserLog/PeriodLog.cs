namespace Silkroad.Smc.Plugins.ConcurrentUserLog
{
    /// <summary>One row of the per-period block: the raw 38-byte record.</summary>
    public sealed class PeriodLog
    {
        internal PeriodLog(LogRecord record)
        {
            Record = record;
        }

        /// <summary>The row's record.</summary>
        public LogRecord Record { get; }
    }
}
