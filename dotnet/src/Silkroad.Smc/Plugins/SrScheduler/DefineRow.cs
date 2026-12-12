namespace Silkroad.Smc.Plugins.SrScheduler
{
    /// <summary>One definition of the 0x8019 answer: its index, name and description as fixed-size character buffers.</summary>
    public sealed class DefineRow
    {
        internal DefineRow(uint index, byte[] name, byte[] description)
        {
            Index = index;
            Name = name;
            Description = description;
        }

        /// <summary>The definition index.</summary>
        public uint Index { get; }

        /// <summary>The name buffer, raw, cut at the first NUL and never longer than 124 bytes.</summary>
        public byte[] Name { get; }

        /// <summary>The description buffer, raw, cut at the first NUL and never longer than 2000 bytes.</summary>
        public byte[] Description { get; }
    }
}
