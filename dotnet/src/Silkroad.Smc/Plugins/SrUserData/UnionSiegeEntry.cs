namespace Silkroad.Smc.Plugins.SrUserData
{
    /// <summary>One siege entry of a 0x8010 union page: a kind byte and its text.</summary>
    public sealed class UnionSiegeEntry
    {
        internal UnionSiegeEntry(byte kind, byte[] text)
        {
            Kind = kind;
            Text = text;
        }

        /// <summary>The kind byte (the siege manager/smith/tamer bits of the union's siege flags).</summary>
        public byte Kind { get; }

        /// <summary>The entry text, raw bytes.</summary>
        public byte[] Text { get; }
    }
}
