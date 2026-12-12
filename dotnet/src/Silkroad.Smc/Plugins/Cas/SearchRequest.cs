using System;

namespace Silkroad.Smc.Plugins.Cas
{
    /// <summary>
    /// The fields of the five-string CAS search request. Which dialog field feeds which string slot, the meaning of
    /// the two flags and the widths of the two numeric values are not confirmed against a server.
    /// </summary>
    public sealed class SearchRequest
    {
        /// <summary>The first text field, raw bytes.</summary>
        public byte[] Text1 { get; set; } = Array.Empty<byte>();

        /// <summary>The second text field, raw bytes.</summary>
        public byte[] Text2 { get; set; } = Array.Empty<byte>();

        /// <summary>The first flag byte.</summary>
        public byte Flag1 { get; set; }

        /// <summary>The second flag byte.</summary>
        public byte Flag2 { get; set; }

        /// <summary>The first u32 value; its width is not confirmed against a server.</summary>
        public uint Value1 { get; set; }

        /// <summary>The second u32 value; its width is not confirmed against a server.</summary>
        public uint Value2 { get; set; }

        /// <summary>The third text field, raw bytes.</summary>
        public byte[] Text3 { get; set; } = Array.Empty<byte>();

        /// <summary>The fourth text field, raw bytes.</summary>
        public byte[] Text4 { get; set; } = Array.Empty<byte>();

        /// <summary>The fifth text field, raw bytes.</summary>
        public byte[] Text5 { get; set; } = Array.Empty<byte>();
    }
}
