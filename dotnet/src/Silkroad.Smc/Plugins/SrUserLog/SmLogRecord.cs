namespace Silkroad.Smc.Plugins.SrUserLog
{
    /// <summary>
    /// One 0x191 record of a 0xB404 SM log page, the <c>_SMCLog</c> row: a 128-byte user id, the category at
    /// +0x80, a 256-byte log text at +0x81 and the 16-byte timestamp at +0x181.
    /// </summary>
    public sealed class SmLogRecord
    {
        internal SmLogRecord(byte category, byte[] userId, byte[] text, LogTimestamp time, byte[] raw)
        {
            Category = category;
            UserId = userId;
            Text = text;
            Time = time;
            Raw = raw;
        }

        /// <summary>The category at record byte +0x80.</summary>
        public byte Category { get; }

        /// <summary>The user id, raw bytes up to the first zero byte.</summary>
        public byte[] UserId { get; }

        /// <summary>The log text, raw bytes up to the first zero byte.</summary>
        public byte[] Text { get; }

        /// <summary>The timestamp at record byte +0x181.</summary>
        public LogTimestamp Time { get; }

        /// <summary>The whole 0x191 record, verbatim.</summary>
        public byte[] Raw { get; }
    }
}
