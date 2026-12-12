using System;

namespace Silkroad.Smc.Plugins.SrUserLog
{
    /// <summary>
    /// One record of a 0x8001 game-log page. The meaning of the fixed fields inside <see cref="Head"/> is not
    /// visible in the export (CAPTURE_GATED); use <see cref="SrUserLogCodec.DecodeCharEvent"/> and
    /// <see cref="SrUserLogCodec.DecodeItemEvent"/> for the fields the live records settle.
    /// </summary>
    public sealed class GameLogRecord
    {
        internal GameLogRecord(byte type, byte[] head, byte[] text1, byte[] text2, byte[] tail)
        {
            Type = type;
            Head = head;
            Text1 = text1;
            Text2 = text2;
            Tail = tail;
        }

        /// <summary>The page type of the record.</summary>
        public byte Type { get; }

        /// <summary>The fixed head, raw: 25 bytes for types 1 and 3, 36 for types 2 and 4, empty otherwise.</summary>
        public byte[] Head { get; }

        /// <summary>The first record string, raw bytes.</summary>
        public byte[] Text1 { get; }

        /// <summary>The second record string, raw bytes.</summary>
        public byte[] Text2 { get; }

        /// <summary>The 8-byte tail of types 2 and 4, raw; empty otherwise.</summary>
        public byte[] Tail { get; }
    }
}
