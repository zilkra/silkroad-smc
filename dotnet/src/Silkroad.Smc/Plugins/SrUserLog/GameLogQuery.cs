using System;

namespace Silkroad.Smc.Plugins.SrUserLog
{
    /// <summary>
    /// The query of a 0x4001 game-log page. <see cref="Text1"/> to <see cref="Text4"/> are raw bytes. Which UI
    /// control feeds the two selector bytes and the four strings is not visible in the export (CAPTURE_GATED).
    /// </summary>
    public sealed class GameLogQuery
    {
        /// <summary>The first selector byte (the value 4 means the type-4 record with the marker).</summary>
        public byte SelectorA { get; set; }

        /// <summary>The second selector byte.</summary>
        public byte SelectorB { get; set; }

        /// <summary>The first query string, raw bytes.</summary>
        public byte[] Text1 { get; set; } = Array.Empty<byte>();

        /// <summary>The second query string, raw bytes.</summary>
        public byte[] Text2 { get; set; } = Array.Empty<byte>();

        /// <summary>The third query string, raw bytes.</summary>
        public byte[] Text3 { get; set; } = Array.Empty<byte>();

        /// <summary>The fourth query string, raw bytes.</summary>
        public byte[] Text4 { get; set; } = Array.Empty<byte>();

        /// <summary>Append the u32 marker 0x32 after the four strings (the selector site of the export).</summary>
        public bool HasMarker { get; set; }

        /// <summary>Append the u32 record limit after the strings (the serial-history sites of the export).</summary>
        public bool HasLimit { get; set; }

        /// <summary>The record limit; 30 by default, as the export sets it.</summary>
        public uint Limit { get; set; } = 30;
    }
}
