using System;

namespace Silkroad.Smc.Plugins.SrUserPunishment
{
    /// <summary>
    /// One register (job 0) or update (job 1) request of the punishment console. The builder serializes it as the
    /// inner 0x7408 message; the caller wraps that in <c>MassiveFrames</c>.
    /// </summary>
    public sealed class PunishmentChange
    {
        /// <summary>The job byte: 0 registers, 1 updates. CAPTURE_GATED: the export never compares the value.</summary>
        public byte Job { get; set; }

        /// <summary>The serial number.</summary>
        public uint SerialNo { get; set; }

        /// <summary>The user jid.</summary>
        public uint UserJid { get; set; }

        /// <summary>The block type.</summary>
        public byte BlockType { get; set; }

        /// <summary>The template text, raw bytes (the executor goes here at register time).</summary>
        public byte[] TemplateText { get; set; } = Array.Empty<byte>();

        /// <summary>The shard id.</summary>
        public ushort ShardId { get; set; }

        /// <summary>The first text field, raw bytes.</summary>
        public byte[] Text1 { get; set; } = Array.Empty<byte>();

        /// <summary>The second text field, raw bytes.</summary>
        public byte[] Text2 { get; set; } = Array.Empty<byte>();

        /// <summary>The third text field, raw bytes.</summary>
        public byte[] Text3 { get; set; } = Array.Empty<byte>();

        /// <summary>The fourth text field, raw bytes.</summary>
        public byte[] Text4 { get; set; } = Array.Empty<byte>();

        /// <summary>The fifth text field, raw bytes.</summary>
        public byte[] Text5 { get; set; } = Array.Empty<byte>();

        /// <summary>
        /// The four 16-byte date-time blocks (RaiseTime, BlockStartTime, BlockEndTime, PunishTime). CAPTURE_GATED:
        /// the fields inside a date block are not shown by the export.
        /// </summary>
        public byte[][] Dates { get; set; } = NewDates();

        private static byte[][] NewDates()
        {
            byte[][] dates = new byte[4][];
            for (int i = 0; i < dates.Length; i++)
            {
                dates[i] = new byte[16];
            }
            return dates;
        }
    }
}
