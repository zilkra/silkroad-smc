namespace Silkroad.Smc.Plugins.SrUserLog
{
    /// <summary>The fields of a type 1 or type 3 game-log record.</summary>
    public sealed class CharEventFields
    {
        internal CharEventFields(LogTimestamp time, byte eventId, uint data1, uint data2)
        {
            Time = time;
            EventId = eventId;
            Data1 = data1;
            Data2 = data2;
        }

        /// <summary>The event time.</summary>
        public LogTimestamp Time { get; }

        /// <summary>The event id.</summary>
        public byte EventId { get; }

        /// <summary>The first data word.</summary>
        public uint Data1 { get; }

        /// <summary>The second data word.</summary>
        public uint Data2 { get; }
    }
}
