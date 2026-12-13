using System.Collections.Generic;

namespace Silkroad.Smc.Plugins.SrScheduler
{
    /// <summary>
    /// The 0x8019 answer to the 0x4019 request: a leading byte that the console reads but never compares, the shard's
    /// clock, and the definition rows.
    /// </summary>
    public sealed class DefineListResult
    {
        internal DefineListResult(byte result, uint serverTime, IReadOnlyList<DefineRow> rows)
        {
            Result = result;
            ServerTime = serverTime;
            Rows = rows;
        }

        /// <summary>The leading byte; the console reads it but does not interpret it.</summary>
        public byte Result { get; }

        /// <summary>The shard's current time in seconds since 1970 (UTC), as the server writes it (SR_ShardManager.exe FUN_004721B0). It is not a count.</summary>
        public uint ServerTime { get; }

        /// <summary>The definition rows, in wire order.</summary>
        public IReadOnlyList<DefineRow> Rows { get; }
    }
}
