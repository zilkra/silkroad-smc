namespace Silkroad.Smc.Plugins.ConcurrentUserLog
{
    /// <summary>One row of the per-shard block: the raw 38-byte record.</summary>
    public sealed class ShardLog
    {
        internal ShardLog(LogRecord record)
        {
            Record = record;
        }

        /// <summary>The row's record.</summary>
        public LogRecord Record { get; }
    }
}
