namespace Silkroad.Smc.Plugins.SrScheduler
{
    /// <summary>
    /// One row of the 0x8020 schedule log. The strings are the raw bytes of their <c>[u16 len]</c> form; the
    /// occurrence time is kept verbatim because the widths of its components are not confirmed against a server.
    /// </summary>
    public sealed class LogRow
    {
        internal LogRow(uint logIndex, byte[] serverType, uint serverBodyId, byte[] defineName, uint scheduleIndex,
            byte[] occurrenceType, byte[] occurrenceTime)
        {
            LogIndex = logIndex;
            ServerType = serverType;
            ServerBodyId = serverBodyId;
            DefineName = defineName;
            ScheduleIndex = scheduleIndex;
            OccurrenceType = occurrenceType;
            OccurrenceTime = occurrenceTime;
        }

        /// <summary>The log index.</summary>
        public uint LogIndex { get; }

        /// <summary>The server type, raw bytes of its <c>[u16 len]</c> string.</summary>
        public byte[] ServerType { get; }

        /// <summary>The server body id.</summary>
        public uint ServerBodyId { get; }

        /// <summary>The definition name, raw bytes of its <c>[u16 len]</c> string.</summary>
        public byte[] DefineName { get; }

        /// <summary>The schedule index.</summary>
        public uint ScheduleIndex { get; }

        /// <summary>The occurrence type, raw bytes of its <c>[u16 len]</c> string.</summary>
        public byte[] OccurrenceType { get; }

        /// <summary>
        /// The 16-byte occurrence time, raw. The console renders it as a date-time string, but the widths of the
        /// components inside the block are not confirmed against a server.
        /// </summary>
        public byte[] OccurrenceTime { get; }
    }
}
