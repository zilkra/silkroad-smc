using System.Collections.Generic;

namespace Silkroad.Smc.Plugins.ServerControl
{
    /// <summary>The decoded 0x8014 suspect-user answer.</summary>
    public sealed class SuspectUserAnswer
    {
        internal SuspectUserAnswer(uint result, ushort shardId, uint command, uint count, IReadOnlyList<uint> jids, bool truncated)
        {
            Result = result;
            ShardId = shardId;
            Command = command;
            Count = count;
            Jids = jids;
            Truncated = truncated;
        }

        /// <summary>The first u32: the result, 1 = done and 2 = failed.</summary>
        public uint Result { get; }

        /// <summary>The shard id the console looks up.</summary>
        public ushort ShardId { get; }

        /// <summary>The command of the request, echoed: 0 register, 1 unregister, 2 show.</summary>
        public uint Command { get; }

        /// <summary>The number of jids that follow.</summary>
        public uint Count { get; }

        /// <summary>The jids that were present; empty on failure.</summary>
        public IReadOnlyList<uint> Jids { get; }

        /// <summary>True when fewer jids than the count were present.</summary>
        public bool Truncated { get; }

        /// <summary>True when the answer reports a failure.</summary>
        public bool Failed => Result == ServerControlCodec.ResultFailure;
    }
}
