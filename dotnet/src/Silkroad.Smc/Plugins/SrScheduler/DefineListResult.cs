using System.Collections.Generic;

namespace Silkroad.Smc.Plugins.SrScheduler
{
    /// <summary>
    /// The 0x8019 answer to the 0x4019 request: a leading byte that the console reads but never compares, a count,
    /// and the definition rows.
    /// </summary>
    public sealed class DefineListResult
    {
        internal DefineListResult(byte result, uint count, IReadOnlyList<DefineRow> rows)
        {
            Result = result;
            Count = count;
            Rows = rows;
        }

        /// <summary>The leading byte; the console reads it but does not interpret it.</summary>
        public byte Result { get; }

        /// <summary>The item count the server sends to the list control.</summary>
        public uint Count { get; }

        /// <summary>The definition rows, in wire order.</summary>
        public IReadOnlyList<DefineRow> Rows { get; }
    }
}
