using System;

namespace Silkroad.Smc.Plugins.SrStatistics
{
    /// <summary>
    /// One report request of the statistics browser. The builder writes <see cref="Kind"/> and then the tail that
    /// kind uses; every other field is ignored for kinds that do not read it.
    /// <para>
    /// The per-kind tail shapes and several widths are not confirmed against a server, so the caller supplies the
    /// values: the distribution of kind 2, the trailing byte of kinds 3, 4, 5, 7 and 10, and the resolution of kind
    /// 0xD. The trailing byte defaults to <see cref="Kind"/> when <see cref="Flag"/> is unset.
    /// </para>
    /// </summary>
    public sealed class StatisticsQuery
    {
        /// <summary>The report kind; see the <c>Kind...</c> constants of <see cref="SrStatisticsCodec"/>.</summary>
        public byte Kind { get; set; } = SrStatisticsCodec.KindGoldAmount;

        /// <summary>Kind 2 only: the level-distribution value. Not confirmed against a server.</summary>
        public byte Distribution { get; set; }

        /// <summary>
        /// Kinds 3, 4, 5, 7 and 10 only: the trailing byte. Not confirmed against a server; unset means the value
        /// of <see cref="Kind"/>, because retail appends it from the same source as the kind byte.
        /// </summary>
        public byte? Flag { get; set; }

        /// <summary>Kind 0xD only: the resolution, which the console validates between 10 and 60. Not confirmed against a server.</summary>
        public byte Resolution { get; set; }

        /// <summary>Kinds 3, 8 and 0xD: the first date as the raw bytes of its <c>[u16 len]</c> string.</summary>
        public byte[] Date1 { get; set; } = Array.Empty<byte>();

        /// <summary>Kinds 8 and 0xD: the second date as the raw bytes of its <c>[u16 len]</c> string.</summary>
        public byte[] Date2 { get; set; } = Array.Empty<byte>();
    }
}
