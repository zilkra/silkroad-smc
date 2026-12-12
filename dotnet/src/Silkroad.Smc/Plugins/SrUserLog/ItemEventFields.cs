namespace Silkroad.Smc.Plugins.SrUserLog
{
    /// <summary>The fields of a type 2 or type 4 game-log record.</summary>
    public sealed class ItemEventFields
    {
        internal ItemEventFields(ulong serial, LogTimestamp time, uint itemRefId, uint data, byte targetStorage,
            byte operation, byte slotFrom, byte slotTo, ulong gold)
        {
            Serial = serial;
            Time = time;
            ItemRefId = itemRefId;
            Data = data;
            TargetStorage = targetStorage;
            Operation = operation;
            SlotFrom = slotFrom;
            SlotTo = slotTo;
            Gold = gold;
        }

        /// <summary>The item serial.</summary>
        public ulong Serial { get; }

        /// <summary>The event time.</summary>
        public LogTimestamp Time { get; }

        /// <summary>The item reference id.</summary>
        public uint ItemRefId { get; }

        /// <summary>The data word.</summary>
        public uint Data { get; }

        /// <summary>The target storage byte.</summary>
        public byte TargetStorage { get; }

        /// <summary>The operation byte.</summary>
        public byte Operation { get; }

        /// <summary>The source slot.</summary>
        public byte SlotFrom { get; }

        /// <summary>The destination slot.</summary>
        public byte SlotTo { get; }

        /// <summary>The gold amount (the 8-byte record tail).</summary>
        public ulong Gold { get; }
    }
}
