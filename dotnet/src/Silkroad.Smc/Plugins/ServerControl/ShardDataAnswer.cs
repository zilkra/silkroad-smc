namespace Silkroad.Smc.Plugins.ServerControl
{
    /// <summary>The decoded 0xB010 shard data answer.</summary>
    public sealed class ShardDataAnswer
    {
        internal ShardDataAnswer(byte result, ushort shardId, byte mode, bool hasValue, byte[] name, ushort maxUser)
        {
            Result = result;
            ShardId = shardId;
            Mode = mode;
            HasValue = hasValue;
            Name = name;
            MaxUser = maxUser;
        }

        /// <summary>The first body byte; 2 means the handler logged a failure and read nothing else.</summary>
        public byte Result { get; }

        /// <summary>The shard id.</summary>
        public ushort ShardId { get; }

        /// <summary>The mode byte: 0 renames, any non-zero value carries a maximum user count.</summary>
        public byte Mode { get; }

        /// <summary>True when the value after the mode was present in the body.</summary>
        public bool HasValue { get; }

        /// <summary>The shard name for mode 0, raw bytes; empty otherwise.</summary>
        public byte[] Name { get; }

        /// <summary>The maximum user count for a non-zero mode; 0 otherwise.</summary>
        public ushort MaxUser { get; }

        /// <summary>True when the answer reports a failure.</summary>
        public bool Failed => Result == ServerControlCodec.ResultFailure;
    }
}
