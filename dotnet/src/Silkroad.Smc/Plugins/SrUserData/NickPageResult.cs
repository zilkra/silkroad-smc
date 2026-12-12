using System.Collections.Generic;

namespace Silkroad.Smc.Plugins.SrUserData
{
    /// <summary>A decoded 0x8008 nickname page.</summary>
    public sealed class NickPageResult
    {
        internal NickPageResult(byte result, bool failed, byte errorCode, byte flag, ushort shard,
            IReadOnlyList<NickEntry> entries)
        {
            Result = result;
            Failed = failed;
            ErrorCode = errorCode;
            Flag = flag;
            Shard = shard;
            Entries = entries;
        }

        /// <summary>The result byte; 2 means the query failed and the page is cleared.</summary>
        public byte Result { get; }

        /// <summary>True when the result byte was 2.</summary>
        public bool Failed { get; }

        /// <summary>The error code of a failed page; 0 otherwise.</summary>
        public byte ErrorCode { get; }

        /// <summary>The flag byte after the result.</summary>
        public byte Flag { get; }

        /// <summary>The shard id.</summary>
        public ushort Shard { get; }

        /// <summary>The entries of the page.</summary>
        public IReadOnlyList<NickEntry> Entries { get; }
    }
}
