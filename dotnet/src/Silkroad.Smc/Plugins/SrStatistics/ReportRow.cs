using System;

namespace Silkroad.Smc.Plugins.SrStatistics
{
    /// <summary>
    /// One record of a 0x8005 report. The record is a fixed-size blob whose columns are not named by the export;
    /// only the leading name buffer is known, and it is kept as raw bytes. The whole record is kept verbatim.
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
        /// The record's leading name buffer, raw: a NUL-terminated string for kinds 4, 6, 7 and 10, a 16-byte name
        /// for kind 3, and the string after the leading u32 for kind 0x19. Empty for the other kinds. Not confirmed
        /// against a server beyond the leading buffer.
        /// </summary>
        public byte[] Name { get; }

        /// <summary>Kind 3 only: the 16-byte description that follows the name, raw. Empty for the other kinds.</summary>
        public byte[] Detail { get; }

        /// <summary>The whole record, raw, in the fixed size the kind gives.</summary>
        public byte[] Bytes { get; }
    }
}
