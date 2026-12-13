using System;

namespace Silkroad.Smc.Plugins.SrStatistics
{
    /// <summary>
    /// One report request of the statistics browser. The builder writes <see cref="Kind"/> and then the tail that
    /// kind uses; every other field is ignored for kinds that do not read it.
    /// <para>
    /// The caller supplies the distribution of kind 2, the dates and the resolution of kind 0xD. The bytes retail
    /// writes as constants (5 for kinds 3 and 5, 100 for kinds 4, 7 and 10) are not fields.
    /// A date is <c>Y-M-D hh:mm:ss</c> with year, month and day not zero padded, for example <c>2026-12-1 00:00:00</c>.
    /// </para>
    /// </summary>
    public sealed class StatisticsQuery
    {
        /// <summary>The report kind; see the <c>Kind...</c> constants of <see cref="SrStatisticsCodec"/>.</summary>
        public byte Kind { get; set; } = SrStatisticsCodec.KindGoldAmount;

        /// <summary>Kind 2 only: the width of one level bucket, 1 to 127.</summary>
        public byte Distribution { get; set; }

        /// <summary>Kind 0xD only: the resolution, which the console validates between 10 and 60.</summary>
        public byte Resolution { get; set; }

        /// <summary>Kind 3: the date; kinds 8 and 0xD: the begin date. The raw bytes of its <c>[u16 len]</c> string.</summary>
        public byte[] Date1 { get; set; } = Array.Empty<byte>();

        /// <summary>Kinds 8 and 0xD: the end date as the raw bytes of its <c>[u16 len]</c> string.</summary>
        public byte[] Date2 { get; set; } = Array.Empty<byte>();
    }
}
