namespace Silkroad.Smc.Plugins.SrUserData
{
    /// <summary>One member of a 0x8010 union page. CAPTURE_GATED: nothing after the rank byte.</summary>
    public sealed class UnionMember
    {
        internal UnionMember(byte[] name, byte rank)
        {
            Name = name;
            Rank = rank;
        }

        /// <summary>The member name, raw bytes.</summary>
        public byte[] Name { get; }

        /// <summary>The rank byte; see <see cref="SrUserDataCodec.UnionRankName"/>.</summary>
        public byte Rank { get; }
    }
}
