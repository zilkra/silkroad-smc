namespace Silkroad.Smc.Plugins.ServerControl
{
    /// <summary>One shard of a 0xB012 shard service list.</summary>
    public sealed class ShardServiceEntry
    {
        internal ShardServiceEntry(ushort shardId, byte serviceType)
        {
            ShardId = shardId;
            ServiceType = serviceType;
        }

        /// <summary>The shard id.</summary>
        public ushort ShardId { get; }

        /// <summary>The service type byte (0 operating, 1 hidden, 2 examine).</summary>
        public byte ServiceType { get; }
    }
}
