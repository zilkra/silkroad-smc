using System.Collections.Generic;

namespace Silkroad.Smc.Plugins.SrUserData
{
    /// <summary>A decoded 0x8010 union (alliance) page.</summary>
    public sealed class UnionPageResult
    {
        internal UnionPageResult(byte result, bool failed, byte errorCode, byte flag, bool hasUnion, byte[] unionName,
            ushort field, ulong value, byte[] introduction, byte introductionFlag, uint memberCount, IReadOnlyList<UnionMember> members, IReadOnlyList<uint> records,
            byte siegeFlags, IReadOnlyList<UnionSiegeEntry> siegeEntries)
        {
            Result = result;
            Failed = failed;
            ErrorCode = errorCode;
            Flag = flag;
            HasUnion = hasUnion;
            UnionName = unionName;
            Field = field;
            Value = value;
            Introduction = introduction;
            IntroductionFlag = introductionFlag;
            MemberCount = memberCount;
            Members = members;
            Records = records;
            SiegeFlags = siegeFlags;
            SiegeEntries = siegeEntries;
        }

        /// <summary>The result byte; 2 means the query failed and the page is cleared.</summary>
        public byte Result { get; }

        /// <summary>True when the result byte was 2.</summary>
        public bool Failed { get; }

        /// <summary>The error code of a failed page; 0 otherwise.</summary>
        public byte ErrorCode { get; }

        /// <summary>The flag byte after the result.</summary>
        public byte Flag { get; }

        /// <summary>True when the flag was 1 and the union fields were decoded.</summary>
        public bool HasUnion { get; }

        /// <summary>The union name, raw bytes.</summary>
        public byte[] UnionName { get; }

        /// <summary>The u16 after the union name.</summary>
        public ushort Field { get; }

        /// <summary>The eight-byte value after the u16, as a u64.</summary>
        public ulong Value { get; }

        /// <summary>The introduction text of the fortress, raw bytes.</summary>
        public byte[] Introduction { get; }

        /// <summary>The byte after the introduction; its meaning is not settled.</summary>
        public byte IntroductionFlag { get; }

        /// <summary>The member count.</summary>
        public uint MemberCount { get; }

        /// <summary>The members.</summary>
        public IReadOnlyList<UnionMember> Members { get; }

        /// <summary>The u32 records of the second list.</summary>
        public IReadOnlyList<uint> Records { get; }

        /// <summary>The siege flags byte (bits 1/2/4 are the siege manager, smith and tamer).</summary>
        public byte SiegeFlags { get; }

        /// <summary>The siege entries. The server may send fewer than it announces.</summary>
        public IReadOnlyList<UnionSiegeEntry> SiegeEntries { get; }
    }
}
