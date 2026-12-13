namespace Silkroad.Smc.Plugins.SrScheduler
{
    /// <summary>
    /// The 0x801B answer to a create or delete, typed: <c>[u8 result][u8 action][u32 define index][u32 schedule index][0x913 record]</c>
    /// (SR_Scheduler.dll LAB_100042F0 reads and ignores all of it and asks for the schedule list again; the server writes the same
    /// fields, SR_ShardManager.exe FUN_004729A0). Result 1 = done. After a create the server puts the new schedule number in
    /// <see cref="ScheduleIndex"/> and in the record. An action other than 0 and 1 is only echoed.
    /// </summary>
    public sealed class ActionAnswer
    {
        internal ActionAnswer(byte result, byte action, uint defineIndex, uint scheduleIndex, ScheduleRecord record)
        {
            Result = result;
            Action = action;
            DefineIndex = defineIndex;
            ScheduleIndex = scheduleIndex;
            Record = record;
        }

        /// <summary>The result byte, 1 = done.</summary>
        public byte Result { get; }

        /// <summary>The action of the request: 0 create, 1 delete.</summary>
        public byte Action { get; }

        /// <summary>The definition index of the request.</summary>
        public uint DefineIndex { get; }

        /// <summary>The schedule index: the deleted one, or the new one after a create.</summary>
        public uint ScheduleIndex { get; }

        /// <summary>The echoed record.</summary>
        public ScheduleRecord Record { get; }
    }
}
