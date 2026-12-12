using System.Collections.Generic;

namespace Silkroad.Smc
{
    /// <summary>One shard of the server architecture (a record of the shard list).</summary>
    public sealed class ShardEntry
    {
        internal ShardEntry(ushort id, ushort users, byte[] record)
        {
            Id = id;
            Users = users;
            Record = record;
        }

        /// <summary>The shard id (the u16 at the start of the record).</summary>
        public ushort Id { get; }

        /// <summary>The users online in the shard (the u16 at offset 0x22d of the record).</summary>
        public ushort Users { get; }

        /// <summary>The whole raw record (0x22f bytes).</summary>
        public byte[] Record { get; }
    }

    /// <summary>The server architecture the GlobalManager sends after a login (message 0xB002): nine lists of raw records.</summary>
    public sealed class Architecture
    {
        internal Architecture(IReadOnlyList<IReadOnlyList<byte[]>> lists, IReadOnlyList<ShardEntry> shards)
        {
            Lists = lists;
            Shards = shards;
        }

        /// <summary>The nine record lists in wire order. The records are kept raw, except those of the shard list.</summary>
        public IReadOnlyList<IReadOnlyList<byte[]>> Lists { get; }

        /// <summary>The shard list (list 5) decoded.</summary>
        public IReadOnlyList<ShardEntry> Shards { get; }
    }
}
