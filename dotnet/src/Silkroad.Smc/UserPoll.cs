using System.Collections.Generic;

namespace Silkroad.Smc
{
    /// <summary>The users online in one shard, as the concurrent-user answer lists it.</summary>
    public sealed class UserPollShard
    {
        internal UserPollShard(ushort id, ushort users)
        {
            Id = id;
            Users = users;
        }

        /// <summary>The shard id.</summary>
        public ushort Id { get; }

        /// <summary>The users online.</summary>
        public ushort Users { get; }
    }

    /// <summary>The concurrent-user answer of the GlobalManager (message 0xB204).</summary>
    public sealed class UserPoll
    {
        internal UserPoll(byte b0, uint total, uint second, uint third, IReadOnlyList<UserPollShard> shards)
        {
            B0 = b0;
            Total = total;
            Second = second;
            Third = third;
            Shards = shards;
        }

        /// <summary>The leading byte. What it counts is not known.</summary>
        public byte B0 { get; }

        /// <summary>The total number of users.</summary>
        public uint Total { get; }

        /// <summary>The second counter. What it counts is not known (the GlobalManager clears it when the day changes).</summary>
        public uint Second { get; }

        /// <summary>The third counter. What it counts is not known.</summary>
        public uint Third { get; }

        /// <summary>The users of each shard.</summary>
        public IReadOnlyList<UserPollShard> Shards { get; }
    }
}
