using System;

namespace Silkroad.Smc.Plugins.SrStatistics
{
    /// <summary>
    /// One record of a 0x8005 report. The record is a fixed-size blob; the leading name buffer is decoded and the
    /// whole record is kept verbatim. Kind 3 records are decoded by <see cref="SrStatisticsCodec.DecodeLastLogout"/>.
    /// </summary>
    public sealed class ReportRow
    {
        internal ReportRow(byte[] name, byte[] detail, byte[] bytes)
        {
            Name = name;
            Detail = detail;
            Bytes = bytes;
        }

        /// <summary>
        /// The record's leading name buffer, raw: a NUL-terminated string for kinds 4, 6, 7 and 10, and the string
        /// after the leading u32 for kind 0x19. Empty for the other kinds.
        /// </summary>
        public byte[] Name { get; }

        /// <summary>Always empty; kept so existing callers still compile.</summary>
        public byte[] Detail { get; }

        /// <summary>The whole record, raw, in the fixed size the kind gives.</summary>
        public byte[] Bytes { get; }
    }
}
