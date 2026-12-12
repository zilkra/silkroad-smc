using System.Collections.Generic;

namespace Silkroad.Smc.Plugins.ConcurrentUserLog
{
    /// <summary>The decoded 0xB412 concurrent-user log answer.</summary>
    public sealed class GetConcurrentUserLogResult
    {
        internal GetConcurrentUserLogResult(ushort header, IReadOnlyList<ShardLog> shards, IReadOnlyList<PeriodLog> periods)
        {
            Header = header;
            Shards = shards;
            Periods = periods;
        }

        /// <summary>The first two body bytes. 0 means the per-shard block follows.</summary>
        public ushort Header { get; }

        /// <summary>The per-shard rows.</summary>
        public IReadOnlyList<ShardLog> Shards { get; }

        /// <summary>The per-period rows.</summary>
        public IReadOnlyList<PeriodLog> Periods { get; }
    }
}
