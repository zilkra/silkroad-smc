using System;

namespace Silkroad.Smc.Plugins.Cas
{
    /// <summary>
    /// The fields of the 0x7419 search request (CAS.dll FUN_10010700). Dates are text like the console writes them:
    /// <c>%d-%d-%d %02d:%02d:%02d</c>, month and day not zero padded, e.g. <c>2026-1-2 03:04:05</c>.
    /// </summary>
    public sealed class SearchRequest
    {
        /// <summary>The start of the period, raw bytes.</summary>
        public byte[] Begin { get; set; } = Array.Empty<byte>();

        /// <summary>The end of the period, raw bytes.</summary>
        public byte[] End { get; set; } = Array.Empty<byte>();

        /// <summary>The category (combo "Category"); 0xFF = any.</summary>
        public byte Category { get; set; } = 0xff;

        /// <summary>The finish type (combo "Type of Fin"); 0xFF = any.</summary>
        public byte FinishType { get; set; } = 0xff;

        /// <summary>The shard id (combo "Shard"); 0xFFFF = any.</summary>
        public ushort ShardId { get; set; } = 0xffff;

        /// <summary>The serial (edit "Serial").</summary>
        public uint Serial { get; set; }

        /// <summary>The reporting user account ("Report User"), under 128 characters in the console.</summary>
        public byte[] ReportUser { get; set; } = Array.Empty<byte>();

        /// <summary>The reporting character ("Report Char"), under 16 characters in the console.</summary>
        public byte[] ReportChar { get; set; } = Array.Empty<byte>();

        /// <summary>The target character ("Target Char"), under 16 characters in the console.</summary>
        public byte[] TargetChar { get; set; } = Array.Empty<byte>();
    }
}
