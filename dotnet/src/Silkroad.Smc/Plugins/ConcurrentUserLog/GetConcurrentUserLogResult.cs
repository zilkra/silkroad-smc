using System.Collections.Generic;

namespace Silkroad.Smc.Plugins.ConcurrentUserLog
{
    /// <summary>The decoded 0xB412 concurrent-user log answer.</summary>
    public sealed class GetConcurrentUserLogResult
    {
        internal GetConcurrentUserLogResult(ushort shardId, IReadOnlyList<LogRecord> records)
        {
            ShardId = shardId;
            Records = records;
        }

        /// <summary>The first two body bytes: the shard id of the request, 0 = all shards.</summary>
        public ushort ShardId { get; }

        /// <summary>The rows of the one block the answer holds.</summary>
        public IReadOnlyList<LogRecord> Records { get; }
    }
}
