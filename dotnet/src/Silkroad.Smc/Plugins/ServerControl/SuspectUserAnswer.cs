using System.Collections.Generic;

namespace Silkroad.Smc.Plugins.ServerControl
{
    /// <summary>The decoded 0x8014 suspect-user answer.</summary>
    public sealed class SuspectUserAnswer
    {
        internal SuspectUserAnswer(uint first, ushort shardId, uint status, uint count, IReadOnlyList<uint> jids, bool truncated)
        {
            First = first;
            ShardId = shardId;
            Status = status;
            Count = count;
            Jids = jids;
            Truncated = truncated;
        }

        /// <summary>The first u32, kept verbatim; its role is not confirmed against a server.</summary>
        public uint First { get; }

        /// <summary>The shard id the console looks up.</summary>
        public ushort ShardId { get; }

        /// <summary>The value the handler tests against 2.</summary>
        public uint Status { get; }

        /// <summary>The claimed number of jids; not confirmed against a server.</summary>
        public uint Count { get; }

        /// <summary>The jids that were present; empty on failure.</summary>
        public IReadOnlyList<uint> Jids { get; }

        /// <summary>True when fewer jids than the count were present.</summary>
        public bool Truncated { get; }

        /// <summary>True when the answer reports a failure.</summary>
        public bool Failed => Status == ServerControlCodec.ResultFailure;
    }
}
