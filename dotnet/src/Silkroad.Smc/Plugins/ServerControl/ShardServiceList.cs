using System.Collections.Generic;

namespace Silkroad.Smc.Plugins.ServerControl
{
    /// <summary>The decoded 0xB012 shard service list answer.</summary>
    public sealed class ShardServiceList
    {
        internal ShardServiceList(byte result, IReadOnlyList<ShardServiceEntry> entries)
        {
            Result = result;
            Entries = entries;
        }

        /// <summary>The first body byte; 2 means the handler logged a failure and read nothing else.</summary>
        public byte Result { get; }

        /// <summary>The shard entries; empty when the result is 2.</summary>
        public IReadOnlyList<ShardServiceEntry> Entries { get; }

        /// <summary>True when the answer reports a failure.</summary>
        public bool Failed => Result == ServerControlCodec.ResultFailure;
    }
}
