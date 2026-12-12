namespace Silkroad.Smc.Plugins.ModulePatch
{
    /// <summary>The decoded 0x1004 console framework message.</summary>
    public sealed class Framework1004Result
    {
        internal Framework1004Result(uint a, uint b)
        {
            A = a;
            B = b;
        }

        /// <summary>The first u32; its meaning is not confirmed against a server.</summary>
        public uint A { get; }

        /// <summary>The second u32; its meaning is not confirmed against a server.</summary>
        public uint B { get; }
    }
}
