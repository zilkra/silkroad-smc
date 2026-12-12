using System;

namespace Silkroad.Smc.Plugins.Cas
{
    /// <summary>
    /// One CAS item action: <c>[u8 action][u32 cas index]</c>, then an optional flag byte and the tail strings in wire
    /// order. Which action value belongs to which tail shape is not confirmed against a server; the action byte is a
    /// free input.
    /// </summary>
    public sealed class ItemAction
    {
        /// <summary>The action byte, a free input.</summary>
        public byte Action { get; set; }

        /// <summary>The CAS item index.</summary>
        public uint CasIndex { get; set; }

        /// <summary>True when a flag byte follows the index.</summary>
        public bool HasFlag { get; set; }

        /// <summary>The flag byte; written only when <see cref="HasFlag"/> is true.</summary>
        public byte Flag { get; set; }

        /// <summary>The tail strings, in wire order, each raw bytes.</summary>
        public byte[][] Strings { get; set; } = Array.Empty<byte[]>();
    }
}
