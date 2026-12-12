namespace Silkroad.Smc.Plugins.SrUserLog
{
    /// <summary>One record of a 0x8018 server-event-log page.</summary>
    public sealed class ServerEventLogRecord
    {
        internal ServerEventLogRecord(uint id, byte[] data, uint serverEventId, byte logType, byte[] text)
        {
            Id = id;
            Data = data;
            ServerEventId = serverEventId;
            LogType = logType;
            Text = text;
        }

        /// <summary>The record id (the SQL <c>ID</c>).</summary>
        public uint Id { get; }

        /// <summary>The 16-byte ODBC timestamp of the event, raw.</summary>
        public byte[] Data { get; }

        /// <summary>The server event id.</summary>
        public uint ServerEventId { get; }

        /// <summary>The log type byte.</summary>
        public byte LogType { get; }

        /// <summary>The description, raw bytes.</summary>
        public byte[] Text { get; }
    }
}
