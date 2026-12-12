namespace Silkroad.Smc.Plugins.SrUserLog
{
    /// <summary>
    /// One record of a 0x800E siege-log page. The field meanings follow the retail shard manager's SELECT
    /// list: fortress id, event time, event id, character id, two data words and the description.
    /// </summary>
    public sealed class SiegeLogRecord
    {
        internal SiegeLogRecord(uint fortressId, byte[] data, byte ev, uint charId, uint data1, uint data2, byte[] text)
        {
            FortressId = fortressId;
            Data = data;
            Event = ev;
            CharId = charId;
            Data1 = data1;
            Data2 = data2;
            Text = text;
        }

        /// <summary>The fortress id (the request's first field selects it).</summary>
        public uint FortressId { get; }

        /// <summary>The 16-byte ODBC timestamp of the event, raw.</summary>
        public byte[] Data { get; }

        /// <summary>The event id.</summary>
        public byte Event { get; }

        /// <summary>The character id.</summary>
        public uint CharId { get; }

        /// <summary>The first data word.</summary>
        public uint Data1 { get; }

        /// <summary>The second data word.</summary>
        public uint Data2 { get; }

        /// <summary>The description, raw bytes.</summary>
        public byte[] Text { get; }
    }
}
