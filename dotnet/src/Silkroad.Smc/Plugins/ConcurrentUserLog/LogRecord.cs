namespace Silkroad.Smc.Plugins.ConcurrentUserLog
{
    /// <summary>
    /// One 38-byte log record, raw. CAPTURE_GATED: the interpretation of the 38 bytes is not settled, so the
    /// record is kept verbatim.
    /// </summary>
    public sealed class LogRecord
    {
        internal LogRecord(byte[] raw)
        {
            Raw = raw;
        }

        /// <summary>The 38 record bytes.</summary>
        public byte[] Raw { get; }
    }
}
