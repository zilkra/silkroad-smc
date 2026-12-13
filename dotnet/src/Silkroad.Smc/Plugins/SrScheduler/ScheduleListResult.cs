using System.Collections.Generic;

namespace Silkroad.Smc.Plugins.SrScheduler
{
    /// <summary>
    /// The 0x801A answer to the 0x401A request: <c>[u8 result][u8 more]</c>, then while more is not zero one 0x913-byte
    /// schedule record and <c>[u8 more]</c> (SR_Scheduler.dll FUN_10003F50). The console reads the result byte and does not compare it.
    /// </summary>
    public sealed class ScheduleListResult
    {
        internal ScheduleListResult(byte result, IReadOnlyList<ScheduleRecord> rows)
        {
            Result = result;
            Rows = rows;
        }

        /// <summary>The result byte; the server writes 1.</summary>
        public byte Result { get; }

        /// <summary>The schedules, in wire order.</summary>
        public IReadOnlyList<ScheduleRecord> Rows { get; }
    }
}
